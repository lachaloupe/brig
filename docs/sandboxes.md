# Sandboxes

`brig run [flags] [command...]` runs a command (`/bin/sh` by default) in a new sandbox and exits with its exit status.
The flags after the command are its own: `brig run sh -c 'echo hi'`.

- Its network leads only to brig (`--net tap`, the default), which decides what becomes of each connection (see [network](network.md)); `--net none` gives it loopback only.
- The root filesystem is an image (`--image`, see [images](images.md)), or a directory (`--rootfs`), mounted read-only under an in-memory layer: the sandbox can change any file, and its changes are gone when it ends.
  The in-memory layer has no limit yet: what the sandbox writes there takes the host's memory, and its processes' memory and CPU have none but the host's.
- `--mount HOST_PATH[:SANDBOX_PATH][:ro|:rw]`, once or more, mounts a folder or a file of the host's, read-write by default.
  What the sandbox writes there is on the host, not in the in-memory layer: mount nothing that holds credentials.
  brig refuses to mount its own files, its images, its configuration (`~/.config/brig` and `/etc/brig`), the root filesystem and `/proc` and `/sys`, or a folder that holds them, and mounts what it checked, whatever becomes of the path since.
  It follows links in the path, which a sandbox may have made in a folder it had read-write.
  What is mounted in a folder isn't in the sandbox: mount it too.
- `--env NAME=VALUE`, once or more, sets a variable of the sandbox's: brig's environment never goes to the sandbox.
- The command runs as root, whatever the image's user, with every capability: root in gVisor's kernel, not the host's.
- On a terminal, the command gets a terminal of the sandbox's own, which brig connects to the caller's as it is: the command can send the caller's any escape sequence, as over SSH.
- The sandbox ends with brig, even if brig is killed.

brig runs as root, as `runsc` needs, and the sandboxes' network needs `ip` (iproute2).
Its working files, such as the sandboxes' runsc bundles, are in `/run/brig`, which only root reaches; the next brig removes those of a brig that died.

## Profiles

A profile is a named set of `brig run`'s flags, with a command: `brig run NAME [ARGS...]` runs its command with `ARGS`, in a sandbox as its flags say.

```yaml
# ~/.config/brig/profiles/tests.yaml
description: Runs the tests of the current directory's project, with no network.
command: [make, test]
image: golang:1.27
mount: ["${cwd}", "${state}/cache:/root/.cache"]
dir: ${cwd}
net: none
log: ${state}/brig.log
```

```sh
brig run tests                 # make test
brig run tests -j4             # make test -j4: the flags after the name are its command's
brig run --net tap tests       # the command line's flags win over the profile's, and lists add up
brig run tests -- sh           # another command, in the profile's sandbox
brig run -- tests              # the program tests, whatever the profiles
brig profile list
brig profile show tests        # the brig run it stands for
```

- Its keys are `brig run`'s flags, without `--`: a value, or a list for a flag given more than once.
- In its values, `${cwd}` is the directory brig runs in, `${state}` the profile's own, for what it keeps (`~/.local/state/brig/NAME`), and `~/` brig's home.
  brig leaves the rest as it is, such as `$VAR` in a `header`.
- brig reads profiles in `~/.config/brig/profiles`, then `/etc/brig/profiles`, and mounts neither in a sandbox: a profile says what a sandbox may do.
  A sandbox may mount what its own profile keeps, but not another's, which may have tokens.
  It reads none in the directory it runs in, which a sandbox may write to.

`brig install NAME` installs a profile in `~/.config/brig/profiles`, and its image's [recipe](images.md#from-a-dockerfile), if it has one, in `~/.config/brig/images`.

- `brig run NAME` installs a profile of [brig's own](../profiles), such as [claude](claude.md), if there is none of that name, and says so.
  It knows their names: no other command has it look for a profile there.
- It takes `profiles/NAME.yaml` and `images/IMAGE/` from brig's repository, as of the release that runs, or from `--source`, or `$BRIG_SOURCE`: a directory, or an https URL, such as a commit's (`https://raw.githubusercontent.com/OWNER/REPO/COMMIT`).
  From a URL, which lists no directory, a recipe is its Dockerfile, its `.dockerignore`, and the files that its `COPY` and `ADD` name, without wildcards, which aren't executable.
- It shows the digests of what it installs, and replaces nothing that differs, such as a recipe with your changes, without `--force`.
- A profile says what a sandbox may do: read it (`brig profile show NAME`), or install a commit's.
