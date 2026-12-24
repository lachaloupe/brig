#!/bin/sh
# Checks the sandboxes that actions start, with their profiles' rights.
. /e2e/lib.sh

if [ "${1-}" = call ]; then
	curl -sS "http://brig.internal/actions/$2" -d "${3-}"
	exit
fi
if [ "${1-}" = inside ]; then
	call() {
		has "$1" "$2" /e2e/reports.sh call "$3" "${4-}"
	}
	has 'connect to' 'what the caller may not reach' curl -sS -m 5 http://target:8081/
	call 'the page' "its profile's rights" fetch
	call '"exit_status": 3' 'an exit status' run '{"words": ["sh", "-c", "exit 3"]}'
	call '--env=X=1 sh' "its arguments aren't brig's" words '{"words": ["--", "--env=X=1", "sh"]}'
	call '"stdout": "false' 'nor its input' run '{"words": ["sh", "-c", "test -t 0 && echo true || echo false"]}'
	call 'log says why' 'a failure' broken
	call 'x\nsub' "a mount in the caller's" linked
	rm -r /srv/work/sub && ln -s /srv/www /srv/work/sub
	call 'log says why' 'through a link of its' linked
	call 'log says why' "a log in the caller's" badlog
	call 'up to this one, the most' '3 levels deep at most' nest
	ok 'each called the next' sh -c 'grep -c level /srv/work/levels | grep -x 3'

	id=$(/e2e/reports.sh call later | sed -n 's/.*"sandbox": "\(brig-[0-9a-f]*\)".*/\1/p')
	until_ok sh -c "/e2e/reports.sh call sandbox-status '{\"id\": \"$id\"}' | grep 'so far'"
	has '"profile": "tool"' 'in the background' /e2e/reports.sh call sandbox-status "{\"id\": \"$id\"}"
	/e2e/reports.sh call later >/dev/null
	/e2e/reports.sh call later >/dev/null
	call '3 sandboxes run already' '3 at once at most' fetch
	has '"state": "stopped"' 'stopped' /e2e/reports.sh call sandbox-stop "{\"id\": \"$id\"}"
	call 'the page' 'its slot is free' fetch
	has 'no such action' 'no other sandboxes' /e2e/reports.sh call sandbox-start '{"command": ["true"]}'
	finish
fi
if [ "${1-}" = nest ]; then
	echo level >>/srv/work/levels
	/e2e/reports.sh call nest
	exit
fi

P=/root/.config/brig/profiles
log=/var/log/brig.log
mkdir -p $P /srv/www /srv/work/sub
echo 'the page' >/srv/www/index.html
echo x >/srv/work/sub/x
busybox-extras httpd -p 8081 -h /srv/www
echo '127.0.0.1 target' >>/etc/hosts
cat >/root/actions.yaml <<'Y'
actions:
  fetch: {sandbox: {profile: fetch}}
  words: {params: {words: {type: array, items: {pattern: .*}}}, sandbox: {profile: words, args: ["{words...}"]}}
  run: {params: {words: {type: array, items: {pattern: .*}}}, sandbox: {profile: tool, args: ["{words...}"]}}
  later: {sandbox: {profile: tool, args: [sh, -c, "echo so far; sleep 60"], background: true}}
  broken: {sandbox: {profile: broken}}
  linked: {sandbox: {profile: linked}}
  badlog: {sandbox: {profile: badlog}}
  nest: {sandbox: {profile: nest}}
Y
printf 'command: [curl, -sS, "http://target:8081/"]\ndefault: deny\nallow-http: GET http://target:8081/**\n' >$P/fetch.yaml
printf 'command: [echo]\nnet: none\n' >$P/words.yaml
printf 'command: [env]\nnet: none\nlog: /var/log/tool.log\n' >$P/tool.yaml
printf 'command: [true]\nnet: none\nmount: /none\n' >$P/broken.yaml
printf 'command: [sh, -c, "ls /mnt; echo sub"]\nnet: none\nmount: /srv/work/sub:/mnt\n' >$P/linked.yaml
printf 'command: [true]\nnet: none\nlog: /srv/work/log\n' >$P/badlog.yaml
printf 'command: [/e2e/reports.sh, nest]\nactions: /root/actions.yaml\naction-sandboxes: 100\nmount: ["/e2e:/e2e:ro", /srv/work]\n' >$P/nest.yaml

brig run --log $log --action-sandboxes 3 --default allow --allow-http 'GET http://none.test/**' --actions /root/actions.yaml \
	--mount /e2e:/e2e:ro --mount /srv/work /e2e/reports.sh inside || fails=1
has 'is a link that a sandbox may have made' 'the log says why' cat $log
has '/srv/work/log: a sandbox may change it' 'and why' cat $log
ok 'it wrote no log there' test ! -e /srv/work/log
has 'command="[env sh -c' "a profile's own log" cat /var/log/tool.log
ok 'none is left' sh -c '! pgrep runsc'
ok 'nothing left mounted' sh -c '! grep /run/brig /proc/mounts'
ok 'no working files left' sh -c "ls /run/brig | grep -vx lock | wc -l | grep -x 0"
has '0 sandboxes run already' 'none, with --action-sandboxes 0' brig run --log $log --action-sandboxes 0 --actions /root/actions.yaml curl -sS http://brig.internal/actions/fetch -d ''
rm $P/fetch.yaml
refused 'no profile "fetch"' 'a profile that is not there' brig run --actions /root/actions.yaml true
finish
