#!/bin/sh
# Checks brig run --image, on an image from a registry, and brig image.
. /e2e/lib.sh

A=alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
STORE=/root/.local/share/brig
mkdir -p /srv/work

has 'ID=alpine' 'an image' brig run --log /tmp/log --image $A --mount /srv/work:/new/work cat /etc/os-release
has 'digest=sha256:' "the image in brig's log" grep 'sandbox start' /tmp/log
ok 'nothing left mounted' sh -c '! grep /run/brig /proc/mounts'
ok 'no mount point in the layers' sh -c "! ls -d $STORE/layers/*/new"
has 'x x' 'the sandbox writes to memory' brig run --net none --image $A sh -c 'echo x >/etc/new && rm /bin/ls && cat /etc/new /etc/new'
refused 'No such file' 'and not to the image' brig run --net none --image $A cat /etc/new
ok 'nor removes what it has' brig run --net none --image $A ls /

has 'alpine' 'list' brig image list
has 'sha256:deacde40' 'pull' brig image pull $A
has 'removed 0 layers' 'prune: an image has its layers' brig image prune
refused 'must not reach' 'refused: a mount of the images' brig run --mount /root/.local true
mkdir -p /root/.docker
refused 'must not reach' "refused: a mount of Docker's credentials" brig run --mount /root/.docker true
mkdir -p /root/.config/containers
refused 'must not reach' "refused: a mount of Podman's credentials" brig run --mount /root/.config/containers true
refused 'both' 'refused: two root filesystems' brig run --image $A --rootfs /var/lib/brig/rootfs true
refused 'give --image' 'refused: no root filesystem' unshare -m sh -c 'mount -t tmpfs none /var/lib/brig && brig run true'
refused 'plain HTTP' 'refused: plain HTTP' brig run --image 10.0.0.1/x true

brig run --net none --image $A sleep 60 &
until_ok grep -q /run/brig/.*/image /proc/mounts
refused 'in use' 'prune: refused while a sandbox runs' brig image prune
kill $!
wait $!
ok 'nothing left mounted after a signal' sh -c '! grep /run/brig /proc/mounts'

ok 'remove' brig image remove $A
has 'removed 1 layers' 'prune' brig image prune
has '0' 'no layer left' sh -c "ls $STORE/layers | wc -l"

# The unit tests, some of which want root.
ok 'its unit tests, as root' env TMPDIR=$STORE/tmp image.test -test.gocoverdir=/cov
finish
