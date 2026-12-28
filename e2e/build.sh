#!/bin/sh
# Checks brig build, whose RUN steps run in sandboxes, and brig run --image on what it built.
. /e2e/lib.sh

A=alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
STORE=/root/.local/share/brig
cat >/usr/local/bin/run <<'X'
#!/bin/sh
exec brig run --net none --log /tmp/run.log --image "$@"
X
chmod +x /usr/local/bin/run
C=/srv/ctx
mkdir -p $C/sub /srv/arc
echo hello >$C/hello.txt
echo secret >$C/secret.txt
echo inner >$C/sub/inner.txt
echo secret.txt >$C/.dockerignore
echo in-archive >/srv/arc/a.txt
tar czf $C/arc.tgz -C /srv/arc a.txt
ln -s /etc/hostname $C/outside
cat >$C/Dockerfile <<D
FROM $A AS base
ARG GREETING=hi
ENV APP=/app
WORKDIR \$APP
COPY . ./
COPY --chmod=0600 hello.txt /etc/hello
RUN echo "\$GREETING from \$(id -u) in \$(pwd)" >run.txt && rm /etc/motd
RUN rm -rf /etc/apk/keys && mkdir /etc/apk/keys && touch /etc/apk/keys/only
RUN chmod u+s /bin/busybox && echo x >/tmp/kept
ADD arc.tgz /opt/arc/
RUN adduser -D app
USER app
RUN (id -u; touch /root/x; grep CapEff /proc/self/status | tr '\\t' ' ') >/tmp/user.txt 2>&1 || true
USER root
RUN ln -s / /escape
COPY hello.txt /escape/srv/escaped

FROM $A
COPY --from=base /app /app
COPY --from=base --chown=nobody:nobody /etc/hello /srv/hello
D
has '[base] FROM' 'build' brig build --log /tmp/log --build-arg GREETING=bonjour t $C
has 'bonjour from 0 in /app hello inner' 'its files' run t sh -c 'cat /app/run.txt /app/hello.txt /app/sub/inner.txt'
has 'No such file' '.dockerignore' run t cat /app/secret.txt
has '600 nobody:nobody' 'COPY --from --chown' run t stat -c '%a %U:%G' /srv/hello
has 'build step end' 'the log' cat /tmp/log

ok 'a stage' brig build --log /tmp/log --build-arg GREETING=bonjour --target base tb $C
ok 'its steps are the same' sh -c "brig build --build-arg GREETING=bonjour --target base tb $C >/tmp/again 2>&1; grep -q 'RUN.*cached' /tmp/again && ! grep RUN /tmp/again | grep -v cached"
has '1000 touch: /root/x: Permission denied CapEff: 0000000000000000' 'USER: no right of root' run tb cat /tmp/user.txt
has 'in-archive only x' 'ADD of an archive, an opaque directory, /tmp' run tb sh -c 'cat /opt/arc/a.txt; ls /etc/apk/keys; cat /tmp/kept'
has 'No such file' 'a file removed' run tb ls /etc/motd
has '4755' 'a setuid program' run tb stat -c %a /bin/busybox
has 'APP=/app' 'ENV' run tb env
has 'hello' "COPY through the image's link to /" run tb cat /srv/escaped
ok 'and not to the host' test ! -e /srv/escaped
ok 'no mount point in the layers' sh -c "! find $STORE/layers -path '*/run/brig*' -o -name resolv.conf | grep ."
ok 'nothing left mounted' sh -c '! grep /run/brig /proc/mounts'
printf 'FROM %s\nCOPY outside /x\n' $A >/tmp/Dockerfile
refused 'no such file' 'COPY of a link out of the context' brig build -f /tmp/Dockerfile no $C

refused 'no such file' 'a Dockerfile that is a link out of the context' sh -c 'mkdir /tmp/linked && ln -s /tmp/Dockerfile /tmp/linked/ && brig build no /tmp/linked'

# An image whose mount points are links to the host's directories.
V=/srv/victim
mkdir -p $V/dir /srv/links/etc /srv/links$V/dir /srv/tmplink
echo the host >$V/dir/marker
for p in proc sys dev run mnt; do ln -s $V/dir /srv/links/$p; done
ln -s $V/resolv /srv/links/etc/resolv.conf
ln -s $V/dir /srv/links/etc/ssl
ln -s $V/dir /srv/tmplink/tmp
mkdir /tmp/links
tar cf /tmp/links/links.tar -C /srv/links .
tar cf /tmp/links/tmp.tar -C /srv/tmplink .
printf 'FROM %s\nADD links.tar /\n' $A >/tmp/links/Dockerfile
ok 'an image whose mount points are links' brig build links /tmp/links
echo 'RUN echo a step; cat /run/marker /etc/ssl/marker; touch /mnt/step /run/step /etc/ssl/step' >>/tmp/links/Dockerfile
brig build links2 /tmp/links >/tmp/links.log 2>&1
brig run --log /tmp/run.log --image links --mount /srv/ctx:/mnt sh -c 'cat /run/marker /etc/ssl/marker; touch /run/step' >>/tmp/links.log 2>&1
printf 'FROM %s\nADD tmp.tar /\nRUN cat /tmp/marker; touch /tmp/step\n' $A >/tmp/links/Dockerfile
refused "/tmp isn't a directory" 'a step whose /tmp is a link' brig build links3 /tmp/links
ok "none leads to the host's" sh -c "! grep 'the host' /tmp/links.log && test \"\$(find $V | sort | tr '\n' ' ')\" = '$V $V/dir $V/dir/marker '"
has "a step" "they lead to the image's" cat /tmp/links.log

echo hello again >$C/hello.txt
ok 'another file in the context' brig build --log /tmp/log t $C
has 'hello again hi from' 'has another image' run t cat /app/hello.txt /app/run.txt

printf 'FROM %s\nRUN echo "nothing more" && wget -qO- http://target:8081/\n' $A >/tmp/Dockerfile
echo '127.0.0.1 target' >>/etc/hosts
mkdir -p /srv/www/cgi-bin
# shellcheck disable=SC2016
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\nwith $HTTP_AUTHORIZATION"\n' >/srv/www/cgi-bin/index.cgi
chmod +x /srv/www/cgi-bin/index.cgi
sed -i 's|8081/|8081/cgi-bin/index.cgi|' /tmp/Dockerfile
busybox-extras httpd -p 8081 -h /srv/www
cat >/usr/local/bin/build <<'X'
#!/bin/sh
exec brig build --log /tmp/net.log --no-cache -f /tmp/Dockerfile "$@" net /srv/ctx
X
chmod +x /usr/local/bin/build
refused 'exit status' 'RUN: a local address, by default' build
# shellcheck disable=SC2016
has 'with Bearer s3cret' 'RUN: as a rule allows, with a credential' env TOKEN=s3cret build --default deny --allow-http 'GET http://target:8081/**' \
	--header 'http://target Authorization: Bearer $TOKEN'
ok 'its log' grep -q 'url=http://target:8081/cgi-bin/index.cgi.*decision=allow' /tmp/net.log
ok 'no credential in the layers nor the log' sh -c "! grep -r s3cret $STORE /tmp/net.log"
refused 'exit status' 'RUN: as the rules refuse' build --default deny

R=/root/.config/brig/images/r
mkdir -p $R
printf 'FROM %s\nRUN echo one >/r\n' $A >$R/Dockerfile
has 'build r [0] RUN echo one >/r' 'a recipe, built for brig run' run r true
has 'one' 'then as it is' run r cat /r
ok 'with nothing to say' sh -c "run r cat /r 2>&1 | grep -x one"
printf 'FROM %s\nRUN echo two >/r\n' $A >$R/Dockerfile
has 'two' 'built again when it changes' run r cat /r
printf 'FROM %s\nRUN echo three >/r\n' $A >$R/Dockerfile
# shellcheck disable=SC2016
has 'got typed' 'built on a terminal, whose input the sandbox then gets' sh -c '(sleep 8; echo typed) | script -qec "run r sh -c \"read -r x; echo got \\\$x\"" /dev/null'
printf 'FROM %s\nRUN echo two >/r\n' $A >$R/Dockerfile
ok 'brig build of a recipe' brig build r
refused 'no recipe' 'brig build of none' brig build none
refused 'must not reach' 'a mount of the recipes' brig run --mount /root/.config true
has 'r ' 'list' brig image list
ok 'remove' brig image remove tb
has 'removed' 'prune' brig image prune
has 'two' 'what is left runs' run r cat /r
finish
