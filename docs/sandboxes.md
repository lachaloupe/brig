# Sandboxes

`brig run [flags] [command...]` runs a command (`/bin/sh` by default) in a new sandbox and exits with its exit status.
The flags after the command are its own: `brig run sh -c 'echo hi'`.

- It has no network but loopback.
- The root filesystem is a directory (`--rootfs`), mounted read-only under an in-memory layer: the sandbox can change any file, and its changes are gone when it ends.
  The in-memory layer has no limit yet: what the sandbox writes there takes the host's memory, and its processes' memory and CPU have none but the host's.
- brig's environment never goes to the sandbox.
- The command runs as root, with every capability: root in gVisor's kernel, not the host's.
- On a terminal, the command gets a terminal of the sandbox's own, which brig connects to the caller's as it is: the command can send the caller's any escape sequence, as over SSH.
- The sandbox ends with brig, even if brig is killed.

brig runs as root, as `runsc` needs.
Its working files, such as the sandboxes' runsc bundles, are in `/run/brig`, which only root reaches; the next brig removes those of a brig that died.
