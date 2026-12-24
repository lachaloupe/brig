#!/bin/sh
# Checks the grants (--grants) of actions, which change while the sandbox runs.
. /e2e/lib.sh

call() {
	want=$1 name=$2 action=$3
	has "$want" "$name" curl -sS "http://brig.internal/actions/$action" -d "$4"
}
if [ "${1-}" = inside ]; then
	call '/greet/world' 'granted' greet '{"name": "world"}'
	call 'no grant' 'not with those arguments' greet '{"name": "mars"}'
	call 'no grant' 'once only' greet '{"name": "world"}'
	call 'no grant' 'not granted' wipe '{}'
	has '"name": "date"' 'the list: what is granted' curl -sS http://brig.internal/actions
	ok 'the list: nothing else' sh -c '! curl -sS http://brig.internal/actions | grep -E "greet|wipe"'
	# The operator grants wipe now, and revokes date.
	until_ok sh -c 'curl -sS http://brig.internal/actions | grep wipe'
	call '"ok": true' 'granted since' wipe '{}'
	call 'no grant' 'revoked' date '{}'
	finish
fi

mkdir -p /srv/cgi-bin
# shellcheck disable=SC2016
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\n$PATH_INFO"\n' >/srv/cgi-bin/x
chmod +x /srv/cgi-bin/x
busybox-extras httpd -p 8081 -h /srv
cat >/tmp/actions.yaml <<'Y'
actions:
  greet:
    params: {name: {}}
    http: {url: "http://127.0.0.1:8081/cgi-bin/x/greet/{name}"}
  date: {http: {url: "http://127.0.0.1:8081/cgi-bin/x/date"}}
  wipe: {http: {url: "http://127.0.0.1:8081/cgi-bin/x/wipe"}}
Y
cat >/tmp/grants.yaml <<'Y'
grants:
  - {name: greet once, actions: [greet], args: {name: [world, moon]}, times: 1}
  - {name: dates, actions: ["da*"], for: 1h}
Y
log=/tmp/brig.log
(
	until_ok grep -q 'action=wipe.*decision=deny' $log
	sleep 1
	echo 'grants: [{name: wipe once, actions: [wipe], times: 1}]' >/tmp/new
	mv /tmp/new /tmp/grants.yaml
) &
ok 'the checks in the sandbox' brig run --log $log --mount /e2e:/e2e:ro --actions /tmp/actions.yaml --grants /tmp/grants.yaml /e2e/grants.sh inside
has 'reason="grant wipe once, action" decision=allow' 'log: by which grant' cat $log
refused 'is for --actions' 'grants for nothing' brig run --grants /tmp/grants.yaml true
refused 'must not reach' 'a mount that holds the grants' brig run --actions /examples/actions/apt.yaml --ssh-known-hosts /dev/null --grants /tmp/grants.yaml --mount /tmp true
finish
