#!/bin/sh
# Checks the coverage in a profile, FILE, against the floors below, and prints it by package.
# Generated files don't count.
set -eu

awk '
BEGIN {
	floor["total"] = 80
}
NR == 1 || $1 ~ /\.cli\.go:/ { next }
{
	statements[$1] = $2
	if ($3 > 0) covered[$1] = 1
}
END {
	for (block in statements) {
		pkg = block
		sub(/\/[^\/]*$/, "", pkg)
		sub(/^github.com\/lachaloupe\/brig\//, "", pkg)
		n = statements[block]
		all[pkg] += n
		all["total"] += n
		if (block in covered) {
			hit[pkg] += n
			hit["total"] += n
		}
	}
	for (pkg in floor) if (!(pkg in all)) {
		printf "%s: no coverage\n", pkg
		status = 1
	}
	for (pkg in all) {
		percent = 100 * hit[pkg] / all[pkg]
		low = (pkg in floor) && percent < floor[pkg]
		printf "%5.1f%%  %s%s\n", percent, pkg, low ? sprintf(": less than %d%%", floor[pkg]) : ""
		if (low) status = 1
	}
	exit status
}' "$1"
