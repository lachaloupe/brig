#!/bin/sh
# Checks brig-git: a rule lets the sandbox push to branches under agent/ only, over SSH and HTTP.
. /e2e/lib.sh

if [ "${1-}" = inside ]; then
	export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@a GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@a
	n=0
	for url in deploy@target:repo.git http://target:8081/cgi-bin/git/repo.git; do
		n=$((n + 1))
		echo "== $url"
		ok 'clone' git clone -q $url /tmp/$n
		cd /tmp/$n || exit 1
		ok 'commit' git commit -q --allow-empty -m $n
		has "agent/$n" 'push to an agent branch' git push origin HEAD:agent/$n
		has 'up-to-date' 'nothing to push' git push origin HEAD:agent/$n
		refused '' 'push to main' git push origin HEAD:main
		refused '' 'push to main too' git push origin HEAD:agent/other HEAD:main
		refused '' 'delete an agent branch' git push origin :agent/$n
	done
	has 'not allowed: agent branches only' 'why, over SSH' git -C /tmp/1 push origin HEAD:main
	has 'not allowed: git only' 'not git' ssh deploy@target id
	finish
fi

ssh-keygen -q -A
adduser -D -s /bin/sh deploy
echo 'deploy:*' | chpasswd -e 2>/dev/null
mkdir -p /root/.ssh /home/deploy/.ssh /srv/cgi-bin
ssh-keygen -q -t ed25519 -N '' -f /root/key
cp /root/key.pub /home/deploy/.ssh/authorized_keys
echo "target $(cat /etc/ssh/ssh_host_ed25519_key.pub)" >/root/.ssh/known_hosts
repo=/home/deploy/repo.git
git config --system safe.directory '*'
git init -q --bare -b main $repo
git -C $repo config http.receivepack true
git init -q /tmp/seed
git -C /tmp/seed -c user.name=x -c user.email=x@x commit -q --allow-empty -m seed
git -C /tmp/seed push -q $repo HEAD:refs/heads/main
chown -R deploy /home/deploy
/usr/sbin/sshd -o PasswordAuthentication=no
cat >/srv/cgi-bin/git <<'C'
#!/bin/sh
export GIT_PROJECT_ROOT=/home/deploy GIT_HTTP_EXPORT_ALL=1
exec git http-backend
C
chmod +x /srv/cgi-bin/git
busybox-extras httpd -p 8081 -h /srv
echo '127.0.0.1 target' >>/etc/hosts

cat >/tmp/rules.yaml <<'Y'
rules:
  - name: the server's name
    when: op.kind == "dns" && op.host == "target"
  - name: over SSH
    when: op.kind == "tcp" && op.host == "target" && op.port == 22
    inspect: ssh
  - name: over HTTP
    when: op.kind == "tcp" && op.host == "target" && op.port == 8081
    inspect: http
  - name: agent branches only
    when: op.kind in ["http", "ssh"] && op.api.action == "push"
    allow: op.api.data.updates.all(u, u.ref.startsWith("refs/heads/agent/") && !u.delete)
    local: true
  - name: git only
    when: op.kind in ["http", "ssh"]
    allow: op.api.plugin == "git"
    local: true
Y
log=/tmp/brig.log
ok 'the checks in the sandbox' brig run --log $log --default deny --rules /tmp/rules.yaml --plugin "$(command -v brig-git)" --ssh-key /root/key --ssh-agent '' \
	--mount /e2e:/e2e:ro /e2e/git.sh inside
has 'refs/heads/agent/1 refs/heads/agent/2 refs/heads/main' 'the branches' sh -c "echo \$(git -C $repo for-each-ref --format='%(refname)')"
has seed 'main as it was' git -C $repo log --format=%s main
has 'plugin=git service="" action=push' 'log: a push' cat $log
finish
