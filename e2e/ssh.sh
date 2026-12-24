#!/bin/sh
# Checks the SSH connections brig inspects: a sandbox logs in without credentials to an sshd in this container, as target.
. /e2e/lib.sh

# What the sandbox checks, all in one.
if [ "${1-}" = inside ]; then
	echo '== allowed'
	has "a  b it's" 'a command' ssh deploy@target "echo 'a  b' \"it's\""
	has 'status=1' 'its exit status' sh -c 'ssh deploy@target test -e /nonexistent; echo status=$?'
	has 'data' 'its input' sh -c 'echo data | ssh deploy@target cat'
	has '(deploy)' 'another port' ssh -p 2222 deploy@target id
	has 'seed' 'git clone' sh -c 'git clone -q deploy@target:repo.git /tmp/repo && git -C /tmp/repo log --format=%s'
	has 'ops' "a shell, with the agent's key" sh -c 'echo whoami | ssh -T ops@target'
	has '/dev/pts/' 'a terminal' sh -c 'echo "tty; exit" | ssh -tt ops@target'
	has 'status=0' 'sftp' sh -c 'echo ls | sftp -q -b - ops@target >/dev/null; echo status=$?'
	has 'SSH-2.0' 'a forward' sh -c 'ssh -W localhost:22 ops@target </dev/null | head -n 1'

	echo '== refused'
	has 'this exec is not allowed: no rule allows it' 'another command' ssh deploy@target id
	has 'status=126' 'its exit status' sh -c 'ssh deploy@target id 2>/dev/null; echo status=$?'
	has 'only plain words' 'two commands' ssh deploy@target 'echo hi; id'
	has 'only plain words' 'a variable' ssh deploy@target 'LD_PRELOAD=/x.so echo hi'
	has 'no terminal' 'a terminal for a command' ssh -tt deploy@target echo hi
	has 'no rule' 'another user' ssh root@target echo hi
	has 'this shell is not allowed' 'a shell' ssh -T deploy@target
	has 'this exec is not allowed' 'git push' sh -c 'cd /tmp/repo && git -c user.name=a -c user.email=a@a commit -q --allow-empty -m x && git push origin HEAD:main'
	has 'forwarding failed' 'another forward' ssh -W localhost:80 ops@target
	has 'forwarding failed' 'a forward from the server' ssh -o ExitOnForwardFailure=yes -R 1234:localhost:22 deploy@target echo hi
	finish
fi

# The server's users, deploy and ops, whom only brig's keys log in as, and a git repository.
ssh-keygen -q -A
mkdir -p /root/.ssh /keys
ssh-keygen -q -t ed25519 -N '' -f /keys/file
ssh-keygen -q -t ed25519 -N '' -f /keys/agent
for user in deploy ops; do
	adduser -D -s /bin/sh $user
	echo "$user:*" | chpasswd -e 2>/dev/null
	mkdir -p /home/$user/.ssh
	cat /keys/file.pub >/home/$user/.ssh/authorized_keys
	chown -R $user /home/$user/.ssh
done
cat /keys/agent.pub >/home/ops/.ssh/authorized_keys
git init -q --bare -b main /home/deploy/repo.git
git init -q /tmp/seed
git -C /tmp/seed -c user.name=x -c user.email=x@x commit -q --allow-empty -m seed
git -C /tmp/seed push -q /home/deploy/repo.git HEAD:refs/heads/main
chown -R deploy /home/deploy/repo.git
/usr/sbin/sshd -o PasswordAuthentication=no -o AcceptEnv='*' -o AllowTcpForwarding=yes
/usr/sbin/sshd -p 2222 -o PasswordAuthentication=no
echo '127.0.0.1 target' >>/etc/hosts
key=$(cut -d ' ' -f 1,2 /etc/ssh/ssh_host_ed25519_key.pub)
printf 'target %s\n[target]:2222 %s\n' "$key" "$key" >/root/.ssh/known_hosts
eval "$(ssh-agent)" >/dev/null
ssh-add -q /keys/agent
log=/tmp/brig.log

ok 'the checks in the sandbox' brig run --log $log --mount /e2e:/e2e:ro --ssh-key /keys/file \
	--allow-ssh 'deploy@target exec echo **' --allow-ssh 'deploy@target exec test -e /*' --allow-ssh 'deploy@target exec cat' \
	--allow-ssh 'deploy@target exec git-upload-pack repo.git' --allow-ssh 'deploy@target:2222 exec id' \
	--allow-ssh 'ops@target shell' --allow-ssh 'ops@target subsystem sftp' --allow-ssh 'ops@target forward localhost:22' \
	/e2e/ssh.sh inside
has 'command="echo '"'"'a  b'"'" 'log: a command' grep 'msg=ssh' $log
has 'command=id reason="no rule allows it" decision=deny' 'log: a refusal' grep 'msg=ssh' $log

echo '== credentials'
has 'no SSH session on target' 'an unknown host key' sh -c '
	ssh-keygen -q -t ed25519 -N "" -f /tmp/other
	echo "target $(cat /tmp/other.pub)" >/tmp/known_hosts
	brig run --log /tmp/other.log --ssh-key /keys/file --ssh-known-hosts /tmp/known_hosts --allow-ssh "deploy@target exec echo" ssh deploy@target echo'
refused 'known hosts' 'no known hosts' brig run --ssh-known-hosts /nonexistent --allow-ssh 'ops@target shell' true
refused 'must reference an existing path' 'no key' brig run --ssh-key /nonexistent --allow-ssh 'ops@target shell' true
refused 'SSH agent' 'no agent' brig run --ssh-agent /nonexistent --allow-ssh 'ops@target shell' true
refused 'must not reach' 'a mount that holds a key' brig run --ssh-key /keys/file --allow-ssh 'ops@target shell' --mount /keys true
refused 'must not reach' "a mount that holds the agent's socket" brig run --allow-ssh 'ops@target shell' --mount "$(dirname "$SSH_AUTH_SOCK")" true
finish
