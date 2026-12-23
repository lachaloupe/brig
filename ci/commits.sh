#!/bin/sh
# Checks that each commit's message is a Conventional Commit (https://www.conventionalcommits.org/en/v1.0.0/), and short.
set -eu

types='build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test'
status=0

fail() {
	echo "$1: $2" >&2
	status=1
}

for c in $(git rev-list --no-merges HEAD); do
	message=$(git log -1 --format=%B "$c")
	subject=$(printf '%s\n' "$message" | head -n 1)
	printf '%s\n' "$subject" | grep -Eq "^($types)(\([a-z0-9-]+\))?!?: [^ ].*[^.]$" || fail "$c" "not a Conventional Commit: $subject"
	[ "${#subject}" -le 72 ] || fail "$c" "a subject of ${#subject} characters, more than 72"
	[ -z "$(printf '%s\n' "$message" | sed -n 2p)" ] || fail "$c" 'no blank line after the subject'
	[ "$(printf '%s\n' "$message" | wc -l)" -le 12 ] || fail "$c" 'more than 12 lines'
	if printf '%s\n' "$message" | grep -Eiq '^(co-authored-by|generated)'; then
		fail "$c" 'an attribution suffix'
	fi
done
exit $status
