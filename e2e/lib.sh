# shellcheck shell=sh
# What the checks share: each sources it, and ends with finish.
fails=0

# ok NAME COMMAND... checks that the command succeeds.
ok() {
	name=$1
	shift
	if got=$("$@" 2>&1 </dev/null); then
		echo "ok    $name"
	else
		echo "FAIL  $name: $got"
		fails=$((fails + 1))
	fi
}

# has WANT NAME COMMAND... checks that the command's output, in one line, has WANT, whatever its status.
has() {
	want=$1 name=$2
	shift 2
	got=$(timeout 60 "$@" 2>&1 </dev/null | tr -d '\r' | tr '\n' ' ')
	case "$got" in
	*"$want"*) echo "ok    $name" ;;
	*)
		echo "FAIL  $name: want $want, got $got"
		fails=$((fails + 1))
		;;
	esac
}

# refused WANT NAME COMMAND... checks that the command fails, and says WANT.
refused() {
	want=$1 name=$2
	shift 2
	if got=$(timeout 60 "$@" 2>&1 </dev/null); then
		echo "FAIL  $name: it succeeded: $got"
		fails=$((fails + 1))
		return
	fi
	case "$got" in
	*"$want"*) echo "ok    $name" ;;
	*)
		echo "FAIL  $name: want $want, got $got"
		fails=$((fails + 1))
		;;
	esac
}

# until_ok COMMAND... waits for the command to succeed, 30 seconds at most.
until_ok() {
	tries=0
	until "$@" >/dev/null 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 300 ] || {
			echo "FAIL  waiting for: $*"
			exit 1
		}
		sleep 0.1
	done
}

# finish ends the checks: if some failed, it shows the end of brig's log, $log, if there is one.
finish() {
	if [ "$fails" -gt 0 ]; then
		echo "$fails failed"
		[ ! -e "${log-}" ] || tail -40 "$log"
	fi
	exit "$((fails > 0))"
}
