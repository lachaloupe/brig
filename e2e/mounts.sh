#!/bin/sh
# Checks brig run --mount and --env: what the sandbox writes and reads of the host's, and what brig refuses to give it.
. /e2e/lib.sh

mkdir -p /srv/work /srv/docs/sub
echo 'a note' >/srv/docs/note
mount -t tmpfs tmpfs /srv/docs/sub
echo hidden >/srv/docs/sub/file
cat >/usr/local/bin/in_sandbox <<'X'
#!/bin/sh
exec brig run --mount /srv/work:/work --mount /srv/docs:/docs:ro --mount /srv/docs/note -w /work "$@"
X
chmod +x /usr/local/bin/in_sandbox
has '/work ' 'working directory' in_sandbox pwd
ok 'write to the host' in_sandbox sh -c 'echo written >out'
has 'written' 'the file is on the host' cat /srv/work/out
has 'a note' 'read-only: read' in_sandbox cat /docs/note
has 'a note' 'a file, at its own path' in_sandbox cat /srv/docs/note
refused 'Read-only' 'read-only: write' in_sandbox sh -c 'echo x >/docs/note'
refused 'No such file' 'not what is mounted in it' in_sandbox cat /docs/sub/file
ok 'no mount point in the root filesystem' sh -c '! ls -d /var/lib/brig/rootfs/work'
ok 'nothing left mounted' sh -c '! grep /run/brig /proc/mounts'

has 'GREETING=hello there' 'a variable' brig run --env 'GREETING=hello there' env
has 'HOME=/work' "a variable instead of brig's" brig run --env HOME=/work env
refused 'want NAME=VALUE' 'a variable with no value' brig run --env NOEQUALS true

ln -s /run /srv/to-run
mkdir -p /srv/run && mount --bind /run /srv/run
mkfifo /srv/fifo
mkdir -p /srv/holds/run /srv/debug && mount --bind /run/brig /srv/holds/run
# shellcheck disable=SC2016
has ' 0 ' "brig's files, mounted in a folder" brig run --mount /srv/holds sh -c 'echo " $(ls /srv/holds/run | wc -l) "'
for m in /run /run/brig / /proc/1:/p /sys/kernel:/k /usr/local/bin /var/lib/brig /srv/to-run:/r /srv/run:/r; do
	refused 'mount' "refused: $m" brig run --mount "$m" true
done
refused 'must not reach' 'refused: / elsewhere' brig run --mount /:/host true
refused 'must not reach' "refused: the logs' folder" brig run --debug /srv/debug --mount /srv/debug true
refused 'root filesystem' 'refused: / as the root filesystem' brig run --rootfs / true
refused 'no such file' 'refused: no such file' brig run --mount /nope true
refused 'not a directory or a regular file' 'refused: a pipe' brig run --mount /srv/fifo true
ok 'nothing left mounted after a refusal' sh -c '! grep /run/brig /proc/mounts && test -z "$(ls /run/brig | grep run-)"'
finish
