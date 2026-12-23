#!/bin/sh
# Checks that the generated files are what go generate writes.
set -eu

copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
cp -R go.mod go.sum cmd "$copy"
dirs=cmd
for d in api examples internal profiles; do
	[ ! -d "$d" ] || dirs="$dirs $d"
done
for d in $dirs; do
	[ "$d" = cmd ] || cp -R "$d" "$copy"
done
(cd "$copy" && go generate ./...)
for d in $dirs; do
	diff -r "$d" "$copy/$d"
done
