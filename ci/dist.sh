#!/bin/sh
# Makes the files of the release $VERSION in dist/: brig and its plugins for each architecture, the gVisor release of the Dockerfile, and SHA256SUMS.
# Their names have no version but gVisor's, so that the latest release's are at releases/latest/download.
set -eu

printf '%s' "$VERSION" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' || {
	echo "VERSION=$VERSION: want a tag, such as v1.2.3" >&2
	exit 1
}
arg() { sed -n "s/^ARG $1=//p" Dockerfile; }

rm -rf dist
mkdir dist
echo "$VERSION" >dist/VERSION
for arch in amd64 arm64; do
	GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X github.com/lachaloupe/cli.Version=$VERSION" -o "dist/$arch/" ./cmd/...
	tar -czf "dist/brig_linux_$arch.tar.gz" --owner 0 --group 0 --numeric-owner --sort name --mtime @0 -C "dist/$arch" .
	rm -r "dist/$arch"
done
gvisor=$(arg GVISOR)
for arch in x86_64 aarch64; do
	file=dist/gvisor_${gvisor}_$arch.tar.bz2
	curl -fsSL --proto '=https' -o "$file" "https://storage.googleapis.com/gvisor/releases/release/$gvisor/$arch/gvisor.tar.bz2"
	echo "$(arg "GVISOR_SHA512_$arch")  $file" | sha512sum -c -
done
cd dist
sha256sum VERSION ./*.tar.* | sed 's|\./||' >SHA256SUMS
