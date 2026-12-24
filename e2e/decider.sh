#!/bin/sh
# Checks a decider of the user's, examples/once: reads pass, and each change once.
# It needs the internet (example.com).
. /e2e/lib.sh

if [ "${1-}" = inside ]; then
	has 200 'a read' curl -sS -o /dev/null -w '%{http_code}' https://example.com/
	has 200 'a read again' curl -sS -o /dev/null -w '%{http_code}' https://example.com/
	has 405 'a change: the server answers' curl -sS -o /dev/null -w '%{http_code}' -X DELETE https://example.com/x
	has 'not allowed: made already, by op' 'the change again' curl -sS -X DELETE https://example.com/x
	has 405 'another change' curl -sS -o /dev/null -w '%{http_code}' -X DELETE https://example.com/y
	has 'connect to' 'not HTTPS' curl -sS http://example.com/
	finish
fi

mkdir /decider
once /decider/sock &
until_ok test -S /decider/sock
ok 'the checks in the sandbox' brig run --log /tmp/brig.log --decider /decider/sock --mount /e2e:/e2e:ro /e2e/decider.sh inside
has 'reason="a change, once" status=405' 'log: its reason' cat /tmp/brig.log
refused 'must not reach' 'a mount that holds its socket' brig run --decider /decider/sock --mount /decider true
refused 'instead of' 'rules with it' brig run --decider /decider/sock --allow-tcp a:1 true
kill $!
has 'resolve host' 'a decider that is gone' brig run --decider /decider/sock curl -sS https://example.com/
finish
