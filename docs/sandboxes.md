# Sandboxes

`brig run [flags] [command...]` runs a command (`/bin/sh` by default) in a new sandbox and exits with its exit status.
The flags after the command are its own: `brig run sh -c 'echo hi'`.

- Its network leads only to brig (`--net tap`, the default), which decides what becomes of each connection (see [network](network.md)); `--net none` gives it loopback only.
- The root filesystem is an image (`--image`, see [images](images.md)), or a directory (`--rootfs`), mounted read-only under an in-memory layer: the sandbox can change any file, and its changes are gone when it ends.
  The in-memory layer has no limit yet: what the sandbox writes there takes the host's memory, and its processes' memory and CPU have none but the host's.
- `--mount HOST_PATH[:SANDBOX_PATH][:ro|:rw]`, once or more, mounts a folder or a file of the host's, read-write by default.
  What the sandbox writes there is on the host, not in the in-memory layer: mount nothing that holds credentials.
  brig refuses to mount its own files, its images and their recipes, the root filesystem and `/proc` and `/sys`, or a folder that holds them, and mounts what it checked, whatever becomes of the path since.
  It follows links in the path, which a sandbox may have made in a folder it had read-write.
  What is mounted in a folder isn't in the sandbox: mount it too.
- `--env NAME=VALUE`, once or more, sets a variable of the sandbox's: brig's environment never goes to the sandbox.
- The command runs as root, whatever the image's user, with every capability: root in gVisor's kernel, not the host's.
- On a terminal, the command gets a terminal of the sandbox's own, which brig connects to the caller's as it is: the command can send the caller's any escape sequence, as over SSH.
- The sandbox ends with brig, even if brig is killed.

brig runs as root, as `runsc` needs, and the sandboxes' network needs `ip` (iproute2).
Its working files, such as the sandboxes' runsc bundles, are in `/run/brig`, which only root reaches; the next brig removes those of a brig that died.
