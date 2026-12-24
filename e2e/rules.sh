#!/bin/sh
# Checks rules as expressions: on names, connections, requests and their bodies.
. /e2e/lib.sh

if [ "${1-}" = inside ]; then
	url=http://bench:8081/cgi-bin/echo
	has 'got GET' 'a local service' curl -sS $url
	has 'got POST {"Privileged":false}' 'a body' curl -sS $url -d '{"Privileged":false}'
	has 'not allowed: no privileged containers' 'another body' curl -sS $url -d '{"Privileged":true}'
	has "the body isn't JSON" 'a body that is no JSON' curl -sS $url -d x
	has 'connect to' 'another port' curl -sS -m 10 http://bench:8082/
	has 'resolve host' 'what no rule names' curl -sS https://example.com/
	has '(root)' 'a command over SSH' ssh root@bench id
	has 'not allowed: only id' 'another command' ssh root@bench ls
	finish
fi

# A service that answers any request with what it got.
mkdir -p /srv/cgi-bin
cat >/srv/cgi-bin/echo <<'C'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'
echo "got $REQUEST_METHOD $(head -c "${CONTENT_LENGTH:-0}")"
C
chmod +x /srv/cgi-bin/echo
busybox-extras httpd -p 8081 -h /srv
busybox-extras httpd -p 8082 -h /srv
echo '127.0.0.1 bench' >>/etc/hosts
ssh-keygen -q -A
mkdir -p /root/.ssh
ssh-keygen -q -t ed25519 -N '' -f /root/key
cp /root/key.pub /root/.ssh/authorized_keys
echo "bench $(cat /etc/ssh/ssh_host_ed25519_key.pub)" >/root/.ssh/known_hosts
/usr/sbin/sshd

mkdir /rules
cat >/rules/rules.yaml <<'Y'
rules:
  - name: bench
    when: op.host == "bench" && (op.kind == "dns" || op.kind == "tcp" && op.port == 8081)
    inspect: http
  - name: ssh
    when: op.kind == "tcp" && op.host == "bench" && op.port == 22
    inspect: ssh
  - name: no privileged containers
    when: op.kind == "http" && op.host == "bench"
    allow: op.http.method == "GET" || !op.http.?json.?Privileged.orValue(false)
    local: true
  - name: only id
    when: op.kind == "ssh"
    allow: op.ssh.request == "exec" && op.ssh.argv == ["id"]
    local: true
Y
log=/tmp/brig.log
ok 'the checks in the sandbox' brig run --log $log --default deny --rules /rules/rules.yaml --ssh-key /root/key --mount /e2e:/e2e:ro /e2e/rules.sh inside
has 'decision=allow reason="no privileged containers"' "log: a rule's name" cat $log
refused 'must not reach' 'a mount that holds the rules' brig run --rules /rules/rules.yaml --ssh-key /root/key --mount /rules true
echo 'rules: [{name: a, when: op.kind ==}]' >/rules/bad.yaml
refused 'rule "a": when:' 'a bad rule' brig run --rules /rules/bad.yaml true
finish
