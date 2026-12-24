#!/bin/sh
# Checks the sandboxes that a sandbox starts (--children), which may do no more than it.
. /e2e/lib.sh

if [ "${1-}" = call ]; then
	curl -sS "http://brig.internal/actions/$2" -d "$3"
	exit
fi
if [ "${1-}" = inside ]; then
	start() {
		has "$1" "$2" /e2e/children.sh call sandbox-start "$3"
	}
	page='"command": ["sh", "-c", "curl -sf http://target:8081/ || echo refused"]'
	other='"command": ["sh", "-c", "curl -sf http://other:8081/ || echo refused"]'
	start '"exit_status": 3' 'an exit status' '{"command": ["sh", "-c", "exit 3"]}'
	# shellcheck disable=SC2016
	start '"stdout": "in: input' 'an input' '{"command": ["sh", "-c", "echo in: $(cat)"], "stdin": "input"}'
	# shellcheck disable=SC2016
	start '"stdout": "/work 1 2' 'a directory, an environment' '{"command": ["sh", "-c", "echo $(pwd) $A $B"], "dir": "/work", "env": ["B=2"]}'
	start 'the page' "its parent's rules" "{$page}"
	start '"stdout": "refused' 'no more than they allow' "{$other}"
	start '"stdout": "refused' 'nor with rules of its own' "{$other, \"allow_http\": [\"GET http://other:8081/**\"]}"
	start '"stdout": "refused' 'less, with rules of its own' "{$page, \"default\": \"deny\"}"
	start 'the page' 'which allow it' "{$page, \"default\": \"deny\", \"allow_http\": [\"GET http://target:8081/\"]}"
	start 'is not allowed' 'which refuse actions' '{"command": ["curl", "-sS", "http://brig.internal/actions/page", "-d", "{}"], "default": "deny"}'
	start 'the page' "its parent's actions" '{"command": ["curl", "-sS", "http://brig.internal/actions/page", "-d", "{}"]}'
	start '"stdout": "written' "its parent's mounts" '{"command": ["sh", "-c", "echo x >/work/out && echo written"]}'
	start 'Read-only' 'a read-only one' '{"command": ["sh", "-c", "echo x >/work/ro"], "mounts": ["/work:ro"]}'
	start 'Read-only' 'a read-only one in another' '{"command": ["sh", "-c", "echo x >/work/keep/x"], "mounts": ["/work"]}'
	start '"stdout": "gone' 'without one' '{"command": ["sh", "-c", "ls /work/out || echo gone"], "mounts": []}'
	until_ok test -e /work/swapped
	start 'marker' 'one whose path became a link' '{"command": ["ls", "/data"], "mounts": ["/data"]}'
	start "not one of this sandbox's" "none of its parent's" '{"command": ["true"], "mounts": ["/etc"]}'
	start 'unknown field' 'no credentials' '{"command": ["true"], "header": ["target A: b"]}'
	start 'No such file' "brig's files" '{"command": ["ls", "/run/brig"]}'

	# Each starts the next.
	echo '{"command": ["/e2e/children.sh", "nest"]}' >/work/nest.json
	/e2e/children.sh nest >/work/nested 2>&1
	ok '3 levels deep at most' sh -c 'grep -c "no such action" /work/depth | grep -qx 1 && grep -c . /work/levels | grep -qx 4'

	id=$(/e2e/children.sh call sandbox-start '{"command": ["sh", "-c", "echo so far; sleep 60"], "background": true}' | sed -n 's/.*"id": "\(brig-[0-9a-f]*\)".*/\1/p')
	/e2e/children.sh call sandbox-start '{"command": ["sleep", "60"], "background": true}' >/dev/null
	/e2e/children.sh call sandbox-start '{"command": ["sleep", "60"], "background": true}' >/dev/null
	has 'run already' '3 at once at most' /e2e/children.sh call sandbox-start '{"command": ["true"]}'
	until_ok sh -c "/e2e/children.sh call sandbox-status '{\"id\": \"$id\"}' | grep 'so far'"
	has '"state": "running"' 'in the background' /e2e/children.sh call sandbox-status "{\"id\": \"$id\"}"
	has '"state": "stopped"' 'stopped' /e2e/children.sh call sandbox-stop "{\"id\": \"$id\"}"
	has 'no sandbox' 'another' /e2e/children.sh call sandbox-status '{"id": "brig-0"}'
	has 'from MCP' 'MCP' curl -sS http://brig.internal/mcp -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox-start","arguments":{"command":["echo","from MCP"]}}}'
	finish
fi
if [ "${1-}" = nest ]; then
	echo level >>/work/levels
	/e2e/children.sh call sandbox-start "$(cat /work/nest.json)" >>/work/depth 2>&1
	exit
fi

log=/tmp/brig.log
mkdir -p /srv/www /work/keep /srv/data
echo 'the page' >/srv/www/index.html
touch /srv/data/marker
busybox-extras httpd -p 8081 -h /srv/www
echo '127.0.0.1 target other' >>/etc/hosts
cat >/tmp/actions.yaml <<'Y'
actions:
  page:
    http: {url: "http://target:8081/"}
Y
# What brig mounted stays, whatever becomes of its path.
(
	until_ok grep -q 'sandbox start' "$log"
	mv /srv/data /srv/moved && ln -s / /srv/data && touch /work/swapped
) &
brig run --log $log --children 3 --default deny --allow-http 'GET http://target:8081/**' --actions /tmp/actions.yaml --env A=1 \
	--mount /e2e:/e2e:ro --mount /work --mount /work/keep:/work/keep:ro --mount /srv/data:/data /e2e/children.sh inside || fails=1
ok 'each ended' sh -c "test \$(grep -c 'sandbox start' $log) = \$(grep -c 'sandbox end' $log)"
has 'parents="[brig-' 'the log has its parents' cat $log
ok 'none is left' sh -c '! pgrep runsc'
ok 'nothing left mounted' sh -c '! grep /run/brig /proc/mounts'
ok 'no working files left' sh -c "ls /run/brig | grep -vx lock | wc -l | grep -x 0"
refused 'wants --net tap' 'no network' brig run --children 1 --net none true
has 'no such action' 'none without --children' brig run --actions /tmp/actions.yaml curl -sS http://brig.internal/actions/sandbox-start -d '{"command": ["true"]}'
printf 'actions:\n  sandbox-start: {http: {url: "http://target/"}}\n' >/tmp/own.yaml
refused "brig's own" 'an action of that name' brig run --actions /tmp/own.yaml true
finish
