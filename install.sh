#!/bin/sh
# Installs brig, its plugins, and the gVisor release it was tested with, on Linux (amd64 or arm64):
#
#   curl -fsSL https://raw.githubusercontent.com/lachaloupe/brig/main/install.sh | sh
#
# BRIG_VERSION    a release's tag, such as v1.2.3: the latest release by default
# BRIG_DIR        where the files go: /usr/local/bin by default, with sudo if it takes it
# BRIG_DOWNLOAD   where the release's files are: at GitHub by default
#
# It checks the files against the release's SHA256SUMS, but not its signature, as it comes from the same place as this script.
set -eu

fail() {
	echo "brig install: $*" >&2
	exit 1
}

# fetch FILE downloads the release's FILE, and checks it, but for SHA256SUMS itself.
fetch() {
	echo "brig install: $url/$1"
	if command -v curl >/dev/null; then
		curl -fsSL --proto "$protocols" -o "$1" "$url/$1" || fail "can't download it"
	else
		wget -q -O "$1" "$url/$1" || fail "can't download it"
	fi
	[ "$1" != SHA256SUMS ] || return 0
	want=$(awk -v name="$1" '$2 == name { print $1 }' SHA256SUMS)
	got=$(sha256sum "$1" | cut -d ' ' -f 1)
	[ -n "$want" ] && [ "$got" = "$want" ] || fail "$1 isn't as SHA256SUMS says"
}

# only_root says that only root may change what is at DIR, or put something else there.
only_root() {
	[ -n "$(find "$1" -prune -user 0 ! -perm -0002 ! -perm -0020)" ] || return 1
	[ "$1" = / ] || only_root "$(dirname "$1")"
}

# allow_userns lets brig, as an ordinary user, use a user namespace where AppArmor refuses them, as on Ubuntu.
allow_userns() {
	[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] && [ -e /etc/apparmor.d/abi/4.0 ] && command -v apparmor_parser >/dev/null || return 0
	# AppArmor knows brig by its path without links; each brig has a profile of its own.
	real=$(cd "$dir" && pwd -P)
	name=$(printf %s "${real#/}/brig" | tr -c 'A-Za-z0-9_-' .)
	# Who may write brig there may then have any program use one: only root, then.
	if [ "$(id -u)" != 0 ] && [ -z "$sudo" ] || ! only_root "$real"; then
		echo "brig install: AppArmor may keep $real/brig from running without root, and others than root may write there: see docs/sandboxes.md"
		return 0
	fi
	# AppArmor uses neither of two profiles for one path.
	path=$(printf %s "$real/brig" | sed 's/[][\.*^$+?(){}|]/\\&/g')
	for other in /etc/apparmor.d/*; do
		if [ -f "$other" ] && [ "$other" != "/etc/apparmor.d/$name" ] && grep -qE "^[[:space:]]*(profile[[:space:]]+([^[:space:]]+[[:space:]]+)?)?\"?$path\"?([[:space:]][^#]*)?\{" "$other"; then
			echo "brig install: $other is brig's profile already"
			return 0
		fi
	done
	cat >profile <<P
# Made by brig's install.sh: lets brig use user namespaces, to run without root.
abi <abi/4.0>,
include <tunables/global>

profile $name "$real/brig" flags=(unconfined) {
  userns,
  @{exec_path} mr,
}
P
	if ! $sudo install -m 644 profile "/etc/apparmor.d/$name"; then
		echo "brig install: can't write /etc/apparmor.d/$name: AppArmor may keep brig from running without root, see docs/sandboxes.md"
		return 0
	fi
	echo "brig install: /etc/apparmor.d/$name"
	$sudo apparmor_parser -r "/etc/apparmor.d/$name" || echo "brig install: AppArmor didn't load it: it may keep brig from running without root"
}

# A script that is cut short does nothing: the last line runs it.
main() {
	dir=${BRIG_DIR:-/usr/local/bin}
	case $dir in /*) ;; *) dir=$PWD/$dir ;; esac
	url=https://github.com/lachaloupe/brig/releases/latest/download
	[ -z "${BRIG_VERSION-}" ] || url=https://github.com/lachaloupe/brig/releases/download/$BRIG_VERSION
	url=${BRIG_DOWNLOAD:-$url}
	protocols='=https'
	[ -z "${BRIG_DOWNLOAD-}" ] || protocols='=http,https'

	[ "$(uname -s)" = Linux ] || fail 'brig runs on Linux only, as gVisor does'
	case $(uname -m) in
	x86_64) arch=amd64 gvisor=x86_64 ;;
	aarch64) arch=arm64 gvisor=aarch64 ;;
	*) fail "no release for $(uname -m)" ;;
	esac
	command -v curl >/dev/null || command -v wget >/dev/null || fail 'it needs curl or wget'
	command -v bzip2 >/dev/null || fail 'it needs bzip2'
	sudo=
	if [ "$(id -u)" != 0 ] && [ ! -w "$dir" ]; then
		command -v sudo >/dev/null || fail "$dir isn't writable, and there is no sudo"
		sudo=sudo
	fi

	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	cd "$tmp"
	fetch SHA256SUMS
	mkdir files
	fetch "brig_linux_$arch.tar.gz"
	tar -xzf "brig_linux_$arch.tar.gz" -C files
	if [ -e "$dir/runsc" ]; then
		echo "brig install: $dir/runsc is there already"
	else
		archive=$(awk -v end="_$gvisor.tar.bz2" '$2 ~ /^gvisor_[0-9.]+_/ && substr($2, length($2) - length(end) + 1) == end { print $2 }' SHA256SUMS)
		[ -n "$archive" ] || fail "the release has no gVisor for $gvisor"
		fetch "$archive"
		# runsc, and what it runs from gvisor-bin beside it.
		tar -xjf "$archive" -C files runsc gvisor-bin
	fi

	(cd files && find . -type f) | sort >names
	while read -r name; do
		name=${name#./}
		$sudo mkdir -p "$(dirname "$dir/$name")"
		$sudo install -m 755 "files/$name" "$dir/$name.new"
		$sudo mv "$dir/$name.new" "$dir/$name"
		echo "brig install: $dir/$name"
	done <names

	[ "$dir" = /usr/local/bin ] || echo "brig install: brig looks for runsc in /usr/local/bin: tell it --runsc $dir/runsc"
	command -v ip >/dev/null || echo 'brig install: brig needs ip, of iproute2, too'
	command -v newuidmap >/dev/null || echo 'brig install: brig needs newuidmap, of uidmap or shadow-utils, to run without root'
	allow_userns
	echo 'brig install: done: try brig run claude'
}

main
