# The brig image stands in for the machine brig runs on: it has gVisor's runsc, and a root filesystem for the sandboxes.
# The Makefile mounts brig in it, so a Go change needs no rebuild of the image.

# The sandbox's root filesystem.
FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS rootfs
# Tools to try the network with.
RUN apk add --no-cache bind-tools ca-certificates curl docker-cli git netcat-openbsd openssh-client

FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# ip, for the sandboxes' network; script, git, and HTTP and SSH servers, for the checks; newuidmap, for those without root.
RUN apk add --no-cache busybox-extras git git-daemon iproute2 openssh setpriv shadow-subids util-linux-misc
# gVisor's release, and its archives' SHA-512, as gVisor publishes them.
ARG GVISOR=20261214.0
ARG GVISOR_SHA512_x86_64=d35b77097cb495e00b506532a66fd0459563cf20aee32df660eed4c51da48f4f39af2551b30cdca0d4e68c51c421ea78a92da22d6e6d4655d756887df9298181
ARG GVISOR_SHA512_aarch64=0afc778f8fb97022db7de6f8cabff82c2d9e588b3630126634f2b2e0c3f3e97dc76994ee015fad0a3d611386ea445e9fdb4d84dafca63528c29abbd1fcb6f09d
# runsc, and the sidecars it runs from gvisor-bin next to it.
RUN set -eu; \
	arch=$(uname -m); \
	case $arch in x86_64) sum=$GVISOR_SHA512_x86_64 ;; aarch64) sum=$GVISOR_SHA512_aarch64 ;; esac; \
	wget -qO /tmp/gvisor.tar.bz2 "https://storage.googleapis.com/gvisor/releases/release/$GVISOR/$arch/gvisor.tar.bz2"; \
	echo "$sum  /tmp/gvisor.tar.bz2" | sha512sum -c -; \
	tar -xjf /tmp/gvisor.tar.bz2 -C /usr/local/bin runsc gvisor-bin; \
	rm /tmp/gvisor.tar.bz2; \
	runsc --version
COPY --from=rootfs / /var/lib/brig/rootfs
