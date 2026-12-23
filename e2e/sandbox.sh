#!/bin/sh
# Checks brig run: the command, its files and its terminal, what it sees of the host, and what is left when it ends.
. /e2e/lib.sh

has 'hello' 'output' brig run echo hello
has 'status 7' 'exit status' sh -c 'brig run sh -c "exit 7"; echo status $?'
refused 'no such file' 'a command that does not exist' brig run /no/such/command
has 'gVisor' "gVisor's kernel" brig run dmesg
has 'uid=0(root)' 'root in the sandbox' brig run id
has '/etc' 'working directory' brig run -w /etc pwd
# shellcheck disable=SC2016
has ' 1 ' 'loopback only' brig run --net none sh -c 'echo " $(grep -c : /proc/net/dev) "; grep -q lo: /proc/net/dev'

export SECRET=s3cret
has ' 0 ' "brig's environment stays out" sh -c 'brig run env | grep -c s3cret | sed "s/.*/ & /"'
ok 'writes in the sandbox' brig run sh -c 'echo x >/etc/changed && rm /bin/ls && test -s /etc/changed'
ok 'and none on the host' sh -c 'test ! -e /var/lib/brig/rootfs/etc/changed && test -e /var/lib/brig/rootfs/bin/ls'

# To a file, after what is already there; from a file, from where its reader is.
{
	echo before
	brig run --log /dev/null sh -c 'echo out; echo err >&2'
	echo after
} >/tmp/out 2>&1
has 'before out err after ' 'output to a file, in order' cat /tmp/out
printf 'first\nsecond\n' >/tmp/in
# shellcheck disable=SC2016
has 'got second ' 'input from a file' sh -c '{ read -r _; echo "got $(brig run cat)"; } </tmp/in'
has 'piped' 'input from a pipe' sh -c 'echo piped | brig run cat'

# shellcheck disable=SC2016
has '/dev/pts/0 xterm' 'a terminal' script -qec 'TERM=xterm brig run sh -c "tty; echo \$TERM"' /dev/null
has 'status 3' 'exit status on a terminal' sh -c "script -qec 'brig run sh -c \"exit 3\"' /dev/null; echo status \$?"

# no_left says what working files brigs left, but for the lock they share, and fails if there are any.
# shellcheck disable=SC2329
no_left() {
	left=$(find /run/brig -mindepth 1 ! -name lock)
	echo "$left"
	[ -z "$left" ]
}
ok 'no working files left' no_left
ok 'a reader that leaves' sh -c 'brig run sh -c "while echo y; do :; done" | head -n 1'
ok 'no working files left after it' no_left

for signal in TERM HUP; do
	brig run sleep 100 &
	pid=$!
	until_ok sh -c 'find /run/brig -name "*.state" | grep .'
	kill -$signal $pid
	wait $pid
	ok "no working files left after SIG$signal" no_left
done

brig run sleep 100 &
pid=$!
until_ok sh -c 'find /run/brig -name "*.state" | grep .'
sleep 1
kill -KILL $pid
wait $pid
until_ok sh -c '! pgrep runsc'
echo 'ok    the sandbox ends with a brig that is killed'
ok 'its working files are left' sh -c 'test -n "$(find /run/brig -name "run-*")"'
ok 'the next brig runs' brig run true
ok 'and removes them' no_left

chmod 755 /run/brig
refused 'others than its owner' 'a working directory others reach' brig run true
finish
