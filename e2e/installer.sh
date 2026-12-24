#!/bin/sh
# Checks install.sh, with a release of its own.
. /e2e/lib.sh

apk add -q bzip2 >/dev/null || exit 1
arch=amd64
[ "$(uname -m)" = x86_64 ] || arch=arm64
R=/srv/release
mkdir -p $R /tmp/files
script() { printf '#!/bin/sh\necho %s\n' "$1" >"$2"; }
script 'brig v1.2.3' /tmp/files/brig
script aws /tmp/files/brig-aws
tar -czf $R/brig_linux_$arch.tar.gz -C /tmp/files .
mkdir -p /tmp/gvisor/gvisor-bin
script runsc /tmp/gvisor/runsc
script sidecar /tmp/gvisor/gvisor-bin/sidecar
echo x >/tmp/gvisor/README
tar -cjf "$R/gvisor_20260101.0_$(uname -m).tar.bz2" -C /tmp/gvisor runsc gvisor-bin README
sums() { (cd $R && sha256sum -- *.tar.* >SHA256SUMS); }
sums
busybox-extras httpd -p 8081 -h /srv

cat >/usr/local/bin/install_to <<'X'
#!/bin/sh
BRIG_DOWNLOAD=${2:-http://127.0.0.1:8081/release} BRIG_DIR=$1 exec sh "${3:-/install.sh}"
X
chmod +x /usr/local/bin/install_to
has 'done' 'it installs' install_to /opt/a
has 'brig v1.2.3' 'brig' /opt/a/brig
has 'aws' 'its plugins' /opt/a/brig-aws
has 'runsc' 'runsc' /opt/a/runsc
has 'sidecar' "runsc's own" /opt/a/gvisor-bin/sidecar
ok 'nothing else' test ! -e /opt/a/README
has 'runsc is there already' 'again: it keeps runsc' install_to /opt/a
has 'tell it --runsc /opt/a/runsc' 'it says where runsc is' install_to /opt/a

ok 'to a relative directory' sh -c 'cd /tmp && install_to there && /tmp/there/brig'

echo changed >>$R/brig_linux_$arch.tar.gz
refused "isn't as SHA256SUMS says" 'another file' install_to /opt/b
sums
sed -i /brig_linux/d $R/SHA256SUMS
refused "isn't as SHA256SUMS says" 'a file without a digest' install_to /opt/b
sums
rm $R/gvisor_*
sums
refused 'no gVisor' 'a release without gVisor' install_to /opt/b
refused "can't download" 'no release' install_to /opt/b http://127.0.0.1:8081/none
head -n -1 /install.sh >/tmp/short.sh
ok 'a script cut short' install_to /opt/b '' /tmp/short.sh
ok 'none of these wrote anything' test ! -e /opt/b
finish
