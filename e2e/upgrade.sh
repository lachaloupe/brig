#!/bin/sh
# Checks brig upgrade, with releases and a release key of its own.
. /e2e/lib.sh

m=$(uname -m)
arch=amd64
[ "$m" = x86_64 ] || arch=arm64
script() { printf '#!/bin/sh\necho %s\n' "$1" >"$2" && chmod +x "$2"; }
BRIG_RELEASE_KEY=$(release keygen /tmp/pub 2>/dev/null)
BRIG_RELEASE_PUBLIC_KEY=$(cat /tmp/pub)
export BRIG_RELEASE_KEY BRIG_RELEASE_PUBLIC_KEY BRIG_RELEASES=http://127.0.0.1:8081

mkdir -p /tmp/new /tmp/gvisor/gvisor-bin /srv/latest/download
script 'the new brig' /tmp/new/brig
script 'the new plugin' /tmp/new/brig-aws
script 'runsc version release-20990101.0' /tmp/gvisor/runsc
script 'the new sidecar' /tmp/gvisor/gvisor-bin/sidecar
publish() {
	d=/srv/download/$1
	mkdir -p "$d"
	echo "${2:-$1}" >"$d/VERSION"
	tar -czf "$d/brig_linux_$arch.tar.gz" -C /tmp/new .
	tar -cjf "$d/gvisor_20990101.0_$m.tar.bz2" -C /tmp/gvisor runsc gvisor-bin
	(cd "$d" && sha256sum -- * >/tmp/sums && mv /tmp/sums SHA256SUMS && release sign SHA256SUMS) || fails=1
}
publish v9.0.0
publish v9.0.1 v9.0.0
publish v9.0.2
echo changed >>/srv/download/v9.0.2/brig_linux_$arch.tar.gz
publish v9.0.3
echo "$(cut -c1-64 /srv/download/v9.0.3/SHA256SUMS | head -1)  more" >>/srv/download/v9.0.3/SHA256SUMS
echo v9.0.0 >/srv/latest/download/VERSION
busybox-extras httpd -p 8081 -h /srv

mkdir -p /opt/brig
cp /usr/local/bin/brig /opt/brig/
script 'runsc version release-20200101.0' /opt/brig/runsc
printf '#!/bin/sh\nexec /opt/brig/brig upgrade --runsc /opt/brig/runsc "$@"\n' >/usr/local/bin/up && chmod +x /usr/local/bin/up
has 'brig: none, which it would upgrade to v9.0.0 runsc: 20200101.0, which it would upgrade to 20990101.0' 'what it would do' up --check
refused 'it has the files of v9.0.0' "another release's files" up --to v9.0.1
refused "isn't as SHA256SUMS says" 'a file with another digest' up --to v9.0.2
refused "didn't sign" 'digests that are not signed' up --to v9.0.3
refused '404' 'no such release' up --to v9.0.4
refused "isn't a release's tag" 'no tag' up --to ../v9.0.0
refused "didn't sign" 'another key' env BRIG_RELEASE_PUBLIC_KEY="$(release keygen /tmp/other >/dev/null 2>&1; cat /tmp/other)" up
has 'release-20200101.0' 'none of these changed a file' /opt/brig/runsc
ok 'nor added one' sh -c 'ls -A /opt/brig | tr "\n" " " | grep -qx "brig runsc "'
has 'brig: v9.0.0, upgraded from none runsc: 20990101.0, upgraded from 20200101.0' 'it upgrades' up
has 'the new brig' 'brig' /opt/brig/brig
has 'the new plugin' 'its plugins' /opt/brig/brig-aws
has 'release-20990101.0' 'runsc' /opt/brig/runsc
has 'the new sidecar' "runsc's own" /opt/brig/gvisor-bin/sidecar

cp /usr/local/bin/brig /opt/brig/
script 'runsc version release-20990102.0' /opt/brig/runsc
has 'runsc: 20990102.0, which it keeps' 'it keeps a newer runsc' up --check
finish
