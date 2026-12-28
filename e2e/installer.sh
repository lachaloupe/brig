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

mkdir -p /etc/apparmor.d/abi
touch /etc/apparmor.d/abi/4.0
script 'loaded $*' /usr/local/bin/apparmor_parser
chmod +x /usr/local/bin/apparmor_parser
ln -s /opt /srv/link
if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
	has 'loaded -r /etc/apparmor.d/opt.a.brig' "AppArmor's profile" install_to /srv/link/a
	ok 'for the brig it installed, without links' grep -q '^profile opt.a.brig "/opt/a/brig" flags=(unconfined) {' /etc/apparmor.d/opt.a.brig
	has 'opt.c.brig' 'another brig' install_to /opt/c
	ok 'whose profile is its own' test -e /etc/apparmor.d/opt.a.brig
	mkdir -p /opt/d && chown nobody /opt/d
	has 'others than root may write' "no profile in a user's directory" install_to /opt/d
	mkdir -p /opt/u/bin && chown nobody /opt/u
	has 'others than root may write' "nor in a directory of root's there" install_to /opt/u/bin
	mkdir -p /opt/g && chmod g+w /opt/g
	has 'others than root may write' "nor in a group's" install_to /opt/g
	mv /etc/apparmor.d/opt.c.brig /etc/apparmor.d/mine
	has '/etc/apparmor.d/mine is' "nor a second one" install_to /opt/c
	ok 'which it does not make' test ! -e /etc/apparmor.d/opt.c.brig
	for header in '/opt/c/brig flags=(unconfined) {' 'profile /opt/c/brig {' 'profile mine "/opt/c/brig" flags=(unconfined) {'; do
		echo "$header" >/etc/apparmor.d/mine
		has '/etc/apparmor.d/mine is' "with $header" install_to /opt/c
	done
	printf 'profile other /bin/other {\n  /opt/c/brig rix,\n}\n' >/etc/apparmor.d/mine
	has 'loaded -r /etc/apparmor.d/opt.c.brig' "one that another's profile only names" install_to /opt/c
	mkdir /etc/apparmor.d/opt.e.brig /etc/apparmor.d/opt.e.brig/profile
	has "can't write /etc/apparmor.d/opt.e.brig" 'a profile it cannot write' install_to /opt/e
	has 'done' 'which does not stop it' install_to /opt/e
	printf '#!/bin/sh\nexit 1\n' >/usr/local/bin/apparmor_parser
	has 'done' 'a profile that does not load' install_to /opt/a
else
	ok 'no profile without AppArmor' sh -c 'install_to /opt/a && ! ls /etc/apparmor.d/*.brig'
fi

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
