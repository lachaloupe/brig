#!/bin/sh
# Checks brig without root: as tester, a user of this container's.
. /e2e/lib.sh

A=alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
H=/home/tester
# With the ID of /cov's owner, to write there; images can't be on the container's own overlayfs.
adduser -D -u "$(stat -c %u /cov)" tester
echo 'tester:100000:65536' | tee /etc/subuid >/etc/subgid
mount -t tmpfs tmpfs $H
mkdir -p $H/work $H/holds/sub $H/.ssh $H/ctx
echo secret >/etc/secret
chmod 600 /etc/secret
mount -t tmpfs tmpfs $H/holds/sub

# An SSH server that lets tester's key in as root, for actions.
ssh-keygen -q -A
ssh-keygen -q -t ed25519 -N '' -f $H/.ssh/key
mkdir -p /root/.ssh
cat $H/.ssh/key.pub >/root/.ssh/authorized_keys
sed -i 's/^root:[^:]*/root:*/' /etc/shadow
/usr/sbin/sshd -o PasswordAuthentication=no -o PermitRootLogin=prohibit-password
printf 'localhost %s\n' "$(cut -d ' ' -f 1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >$H/.ssh/known_hosts
cat >$H/actions.yaml <<'Y'
actions:
  whoami:
    description: Say who runs it.
    ssh: {to: root@localhost, argv: [id, -un]}
Y
printf 'FROM %s\nRUN mkdir /d && touch /d/old && adduser -D app\nRUN rm -rf /d && mkdir /d && touch /d/new && chown app /d/new\n' $A >$H/ctx/Dockerfile
chown -R tester: $H/work $H/holds $H/.ssh $H/ctx $H/actions.yaml $H

# as_tester runs a command as tester.
# CAP_SYS_ADMIN is only for a host whose AppArmor refuses user namespaces to others, such as Ubuntu: brig drops it for the namespace's.
cat >/usr/local/bin/as_tester <<'X2'
#!/bin/sh
cd /home/tester && exec env XDG_RUNTIME_DIR=/run/user/12345 HOME=/home/tester USER=tester \
	setpriv --reuid tester --regid tester --init-groups --inh-caps +sys_admin --ambient-caps +sys_admin "$@"
X2
cat >/usr/local/bin/run <<X2
#!/bin/sh
exec as_tester brig run --image $A "\$@"
X2
chmod +x /usr/local/bin/as_tester /usr/local/bin/run

mkdir -p $H/.docker
printf '#!/bin/sh\necho no keyring; exit 1\n' >/usr/local/bin/docker-credential-broken
chmod +x /usr/local/bin/docker-credential-broken
echo '{"credsStore": "broken"}' >$H/.docker/config.json
chown -R tester: $H/.docker
has 'no credentials for' 'pull, with a credential helper that fails' as_tester brig image pull $A
ok 'pulled' as_tester sh -c 'brig image list | grep alpine'
has 'uid=0(root)' 'root in the sandbox' run --net none id
has 'status 7' 'exit status' sh -c 'run --net none sh -c "exit 7"; echo status $?'
has 'piped' 'input from a pipe' sh -c 'echo piped | run --net none cat'
# shellcheck disable=SC2016
has 'got typed' 'a terminal' sh -c '(sleep 5; echo typed) | script -qec "run --net none sh -c \"read -r x; echo got \\\$x\"" /dev/null'

mkdir -p $H/bin
printf '#!/bin/sh\ntouch /tmp/planted\n' >$H/bin/newuidmap
chmod +x $H/bin/newuidmap
ok "with a newuidmap in the user's \$PATH" sh -c "PATH=$H/bin:\$PATH run --net none true"
ok 'which brig does not run' test ! -e /tmp/planted

mkdir -p /etc/brig
chmod 700 /etc/brig
ok "with an /etc/brig that only root reads" run --net none true
chmod 755 /etc/brig
mkdir -m 700 /etc/brig/profiles
ok 'or whose profiles only root reads' run --net none true
has 'no profile' 'nor does brig profile say otherwise' as_tester brig profile show none
refused 'the host may have a profile claude' "brig's own profile in place of the host's" as_tester brig run claude
ok 'which it does not install' test ! -e $H/.config/brig/profiles/claude.yaml
has "without the host's configuration" 'which it says' run --net none true
rmdir /etc/brig/profiles
mkdir -m 700 /etc/brig/images
mkdir /etc/brig/profiles
printf 'command: [echo, the host has it]\nimage: %s\nnet: none\n' $A >/etc/brig/profiles/hosts.yaml
has 'the host has it' "the host's profile, if only its images are root's" as_tester brig run hosts
chmod 600 /etc/brig/profiles/hosts.yaml
refused 'permission denied' "a host's profile that only root reads" as_tester brig run hosts
as_tester brig build mine ctx 2>/dev/null
has 'the one you built' "tester's own image, which it says" as_tester brig run --net none --image mine true
ok 'and runs' as_tester brig run --net none --image mine true
refused 'the host may have a recipe' "no registry's image for a recipe it can't read" as_tester brig run --net none --image alpine true
rm -r /etc/brig
refused 'newgrp' "another group than the user's own" env -i PATH="$PATH" HOME=$H setpriv --reuid tester --regid nogroup --clear-groups brig run true
touch /tmp/fd3
chown tester /tmp/fd3
ok "the caller's own descriptors" sh -c 'run --net none --log /dev/fd/3 true 3>>/tmp/fd3 && grep -q "sandbox end" /tmp/fd3'

echo '== files'
ok 'write to a mount' run --net none --mount $H/work:/work sh -c 'touch /work/root /work/other && chown 5 /work/other'
has "$(id -u tester) 100004 " "they are tester's, and one of tester's IDs'" stat -c %u $H/work/root $H/work/other
refused 'Permission denied' "not root's files" run --net none --mount /etc/secret:/s cat /s
refused 'something is mounted in it' 'a folder with a mount in it' run --net none --mount $H/holds:/h true
refused 'must not reach' "a mount of brig's files" run --net none --mount $H/.local/share true


# brig's own directory, through a link: what is mounted must outlive the sandbox.
mkdir -p $H/real $H/keep
ln -s $H/real $H/link
echo precious >$H/keep/file
chown -R tester: $H/real $H/keep
has 'file' 'a mount, with a home behind a link' as_tester env XDG_DATA_HOME=$H/link brig run --net none --image $A --mount $H/keep:/k ls /k
has 'precious' 'which keeps its files' cat $H/keep/file

mkdir -p /run/user/0 && chmod 700 /run/user/0
ok "a mount, with root's \$XDG_RUNTIME_DIR" as_tester env XDG_RUNTIME_DIR=/run/user/0 brig run --net none --image $A --mount $H/work true

mkdir -p $H/.config/brig/profiles
printf 'command: [echo, started]\nimage: %s\nnet: none\n' $A >$H/.config/brig/profiles/other.yaml
printf 'actions:\n  other:\n    description: Start another.\n    sandbox: {profile: other}\n' >$H/other.yaml
chown -R tester: $H/.config $H/other.yaml
has 'started' 'nor for a sandbox that an action starts' as_tester env XDG_RUNTIME_DIR=/run/user/0 brig run --image $A --mount $H/work --actions $H/other.yaml \
	wget -q -O - --post-data '{}' http://brig.internal/actions/other

echo '== images'
ok 'build' as_tester brig build tb ctx
has 'app new ' 'a layer that hides others' as_tester brig run --net none --image tb sh -c 'stat -c %U /d/new; ls /d'
adduser -D other
mkdir /home/other/.config
refused 'must not reach' "where brig's configuration would be, with sudo" env SUDO_UID="$(id -u other)" brig run --net none --mount /home/other/.config true
mkdir /home/other/project
ok 'but not a project' env SUDO_UID="$(id -u other)" brig run --net none --mount /home/other/project true
refused 'must not reach' "a mount of tester's images, with sudo" env SUDO_UID="$(id -u tester)" brig run --net none --mount $H true
refused "another user's images" "not root's store" env XDG_DATA_HOME=$H/.local/share brig image list
printf 'FROM %s\nCOPY --chown=200001 Dockerfile /f\n' $A >$H/ctx/Dockerfile
refused '/etc/subuid' "a file of a user that tester has no ID for" as_tester brig build high ctx
echo 'tester:300000:200000' | tee -a /etc/subuid >>/etc/subgid
ok 'with more IDs' as_tester brig build high ctx
ok 'prune' as_tester brig image prune

echo '== network'
busybox-extras httpd -p 8081 -h /srv
echo page >/srv/index.html
echo '127.0.0.1 target' >>/etc/hosts
has 'page' 'as a rule allows' run --default deny --allow-http 'GET http://target:8081/**' wget -q -O - http://target:8081/index.html
refused '403' 'as the rules refuse' run --default deny --allow-http 'GET http://target:8081/other' wget -q -O - http://target:8081/index.html
has '"stdout": "root' 'an action, as root of this host' run --actions $H/actions.yaml --ssh-key $H/.ssh/key --ssh-known-hosts $H/.ssh/known_hosts \
	wget -q -O - --post-data '{}' http://brig.internal/actions/whoami

echo '== end'
ok 'working files that only brig sees' sh -c 'run --net none sleep 3 & sleep 2; [ -d /home/tester/.local/share/brig/run ] && [ -z "$(ls -A /home/tester/.local/share/brig/run)" ]; r=$?; wait; exit $r'
# shellcheck disable=SC2329
nothing_runs() {
	! pgrep -af 'sleep 1234|runsc|brig run'
}
for signal in INT TERM KILL; do
	run --net none sleep 1234 &
	pid=$!
	until_ok pgrep -f 'runsc-sandbox'
	kill -$signal $pid
	wait $pid
	sleep 2
	ok "nothing runs after SIG$signal" nothing_runs
done

sh -c 'trap "" HUP; exec run --net none sleep 1234' &
pid=$!
until_ok pgrep -f 'runsc-sandbox'
kill -HUP $pid
sleep 2
ok 'nohup' pgrep -f 'runsc-sandbox'
kill -TERM $pid
wait $pid

echo '== refused'
sed -i /tester/d /etc/subuid
refused 'no IDs for tester' 'a user without IDs' run --net none true
finish
