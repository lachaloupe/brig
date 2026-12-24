#!/bin/sh
# Checks the actions (--actions), which brig does over SSH, on an sshd in this container, and over HTTP; and those of examples/actions, on web1, the same sshd.
. /e2e/lib.sh

call() {
	curl -sS "http://brig.internal/actions/$1" -d "$2"
}
case "${1-}" in
call)
	call "$2" "$3"
	exit
	;;
inside)
	does() {
		has "$1" "$2" /e2e/actions.sh call "$3" "$4"
	}
	mcp() {
		has "$1" "$2" curl -sS http://brig.internal/mcp -d "$3"
	}
	has 'greet: Say hello' 'help' curl -sS http://brig.internal/
	# shellcheck disable=SC2016
	does '"stdout": "hello it'"'"'s $(id)' 'over SSH, as one word' greet '{"name": "it'"'"'s $(id)"}'
	does 'it starts with -' 'an option' greet '{"name": "-n"}'
	does 'missing' 'no argument' greet '{}'
	does '"ok": true' 'an input' write '{"note": "a note"}'
	does '"exit_status": 3' 'an exit status' fail '{"status": 3}'
	does 'POST /things/a s3cret {\"thing\":\"a\"}' 'over HTTP, with the credential' create '{"thing": "a"}'
	does 'is not allowed: not this one' 'what a rule refuses' create '{"thing": "b"}'
	mcp '"name": "write"' 'MCP: the tools' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
	mcp 'hello mcp' 'MCP: a call' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"greet","arguments":{"name":"mcp"}}}'
	has 'connect to' 'another port of brig' curl -sS http://brig.internal:81/
	has 'Could not resolve' 'the server itself' curl -sS http://target/
	finish
	;;
examples)
	does() {
		has "$1" "$2" /e2e/actions.sh call "$3" "$4"
	}
	does 'apt-get update' 'apt: update' apt-update '{}'
	does 'apt-get install -y --no-install-recommends -- jq curl' 'apt: install' apt-install '{"packages": ["jq", "curl"]}'
	does "isn't one of" 'apt: an option' apt-install '{"packages": ["-oAPT::Update::Pre-Invoke::=id"]}'
	does 'added docker' 'apt: a repository' apt-add-repository '{"repository": "docker"}'
	does "isn't one of" 'apt: another repository' apt-add-repository '{"repository": "evil"}'

	does 'root:' 'system: a file only root reads' system-read '{"path": "/etc/shadow"}'
	does "/home/alice/secret isn't in the system view" 'system: a home' system-read '{"path": "/home/alice/secret"}'
	does "/root/secret isn't in the system view" "system: root's home" system-read '{"path": "/root/secret"}'
	does "/home/alice/secret isn't in the system view" 'system: a link into a home' system-read '{"path": "/tmp/to-alice"}'
	does "/home/alice/secret isn't in the system view" 'system: ..' system-read '{"path": "/etc/../home/alice/secret"}'
	does "isn't in the system view" "system: a process's environment" system-read '{"path": "/proc/self/environ"}'
	does "/dev/null isn't a file" 'system: a device' system-read '{"path": "/dev/null"}'
	does "/home isn't in the system view" 'system: list the homes' system-list '{"path": "/home"}'
	does 'needle-system' 'system: list' system-list '{"path": "/etc"}'
	does '"stdout": "/etc/needle-system:1:needle in the system\n" }' 'system: search, not in the homes' system-search '{"path": "/", "pattern": "^needle in"}'
	does "not in the kernel's files" "system: search the kernel's files" system-search '{"path": "/proc", "pattern": "x"}'
	does "/srv/moved/bob smith/secret isn't in the system view" 'system: a home elsewhere, with a space' system-read '{"path": "/srv/bob smith/secret"}'
	does '"stdout": "/etc/needle-system\n" }' 'system: find, not in the homes' system-find '{"path": "/", "name": "needle*"}'

	does "alice's secret" 'homes: a home' homes-read '{"path": "/home/alice/secret"}'
	does "root's secret" "homes: root's home" homes-read '{"path": "/root/secret"}'
	does "/etc/shadow isn't in the homes view" 'homes: the system' homes-read '{"path": "/etc/shadow"}'
	does "/etc/shadow isn't in the homes view" 'homes: a link out of a home' homes-read '{"path": "/home/alice/to-shadow"}'
	does "/ isn't in the homes view" 'homes: list /' homes-list '{"path": "/"}'
	does 'bob' 'homes: list the homes' homes-list '{"path": "/home"}'
	does "\"stdout\": \"/home/bob/notes:1:needle in bob's home\\n\" }" 'homes: search' homes-search '{"path": "/home", "pattern": "needle in bob"}'
	does '{   "ok": true,   "exit_status": 0 }' 'homes: search, not out of the homes' homes-search '{"path": "/home", "pattern": "^root:"}'
	does '/home/alice/secret' 'homes: find' homes-find '{"path": "/home", "name": "secret"}'
	finish
	;;
esac

# The server, target and web1, where only brig's key logs in.
ssh-keygen -q -A
ssh-keygen -q -t ed25519 -N '' -f /tmp/key
mkdir -p /root/.ssh /srv/cgi-bin
adduser -D deploy
echo 'deploy:*' | chpasswd -e 2>/dev/null
mkdir -p /home/deploy/.ssh
cp /tmp/key.pub /root/.ssh/authorized_keys
cp /tmp/key.pub /home/deploy/.ssh/authorized_keys
chown -R deploy /home/deploy/.ssh
/usr/sbin/sshd -o PasswordAuthentication=no
echo '127.0.0.1 target web1' >>/etc/hosts
echo "target,web1 $(cat /etc/ssh/ssh_host_ed25519_key.pub)" >/root/.ssh/known_hosts

cat >/srv/cgi-bin/things <<'C'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n%s /things%s %s ' "$REQUEST_METHOD" "$PATH_INFO" "${HTTP_AUTHORIZATION#Bearer }"
cat
C
chmod +x /srv/cgi-bin/things
busybox-extras httpd -p 8081 -h /srv

cat >/tmp/actions.yaml <<'Y'
actions:
  greet:
    description: Say hello on target.
    params: {name: {}}
    ssh: {to: deploy@target, argv: [echo, hello, "{name}"]}
  write:
    params: {note: {}}
    ssh: {to: deploy@target, script: "cat >/tmp/note", stdin: "{note}"}
  fail:
    params: {status: {type: integer}}
    ssh: {to: deploy@target, script: 'exit "$1"', argv: ["{status}"]}
  create:
    params: {thing: {enum: [a, b]}}
    http: {url: "http://target:8081/cgi-bin/things/{thing}", json: {thing: "{thing}"}}
Y
cat >/tmp/rules.yaml <<'Y'
rules:
  - name: not this one
    when: op.kind == "action" && op.action.args == {"thing":"b"}
    allow: "false"
Y
log=/tmp/brig.log
# shellcheck disable=SC2016
ok 'the checks in the sandbox' env TOKEN=s3cret brig run --log $log --default deny --mount /e2e:/e2e:ro --actions /tmp/actions.yaml --rules /tmp/rules.yaml \
	--header 'http://target Authorization: Bearer $TOKEN' --ssh-key /tmp/key /e2e/actions.sh inside
has 'a note' 'the input is on target' cat /tmp/note
has 'does="deploy@target echo hello mcp" reason=action decision=allow' 'log: a call' cat $log
has 'reason="not this one" decision=deny' 'log: a refusal' cat $log
ok 'log: no credential' sh -c "! grep s3cret $log"
refused 'must not reach' 'a mount that holds the actions' brig run --actions /tmp/actions.yaml --ssh-key /tmp/key --mount /tmp true
refused 'wants --net tap' 'no network' brig run --net none --actions /tmp/actions.yaml true
echo 'actions: {x: {}}' >/tmp/bad.yaml
refused 'want ssh, http or sandbox' 'a bad action' brig run --actions /tmp/bad.yaml true

echo '== examples'
# web1: its apt-get and curl say what they are asked, and its homes and system have a needle each, and links to each other.
printf '#!/bin/sh\necho "apt-get $*"\n' >/usr/local/bin/apt-get
# shellcheck disable=SC2016
printf '#!/bin/sh\ntouch "$3"\n' >/usr/local/bin/curl
chmod +x /usr/local/bin/apt-get /usr/local/bin/curl
for user in alice bob; do
	adduser -D "$user"
	echo "$user's secret" >"/home/$user/secret"
	echo "needle in $user's home" >"/home/$user/notes"
	chmod 600 "/home/$user/secret" "/home/$user/notes"
done
mkdir -p '/srv/moved/bob smith'
ln -s /srv/moved/* /srv/
echo 'needle, and a secret' | tee '/srv/moved/bob smith/secret' >'/srv/moved/bob smith/needles'
echo 'smith:x:1500:1500::/srv/bob smith:/bin/sh' >>/etc/passwd
echo "root's secret" >/root/secret
echo 'needle in root' >/root/notes
echo 'needle in the system' >/etc/needle-system
ln -s /home/alice/secret /tmp/to-alice
ln -s /etc/shadow /home/alice/to-shadow
ok 'the checks in the sandbox' brig run --log $log --mount /e2e:/e2e:ro --actions /examples/actions/apt.yaml --actions /examples/actions/inspect.yaml --ssh-key /tmp/key \
	/e2e/actions.sh examples
has 'download.docker.com' "web1 has docker's repository" cat /etc/apt/sources.list.d/docker.list /etc/apt/keyrings/docker.asc
finish
