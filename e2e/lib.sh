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
	got=$(timeout 60 "$@" 2>&1 </dev/null | tr '\n' ' ')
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

finish() {
	[ "$fails" -eq 0 ] || echo "$fails failed"
	exit "$((fails > 0))"
}
