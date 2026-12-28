# Images

`brig run --image NAME` runs a sandbox on an image, with its environment, which brig builds from a Dockerfile, or pulls from a registry, for this host's platform.

```sh
brig run --image alpine:3    # a registry's
brig build app ./app         # ./app/Dockerfile, with ./app as its context
brig run --image app
```

## From a registry

```sh
brig image pull alpine:3     # again, as the registry has it now
brig image list
brig image remove alpine:3
brig image prune             # the layers no image has
```

- brig pulls an image once: `brig image pull` updates it, for the next sandboxes.
  A tag may name another image by then; `alpine@sha256:...` is always the same one.
- brig checks each layer against the image's digest and its own, whatever the registry sends.
- It logs in to a registry with the credentials of Docker's configuration (`~/.docker/config.json`), if it has some, and its credential helpers, or else of Podman's (`auth.json`).
  [Without root](sandboxes.md#without-root), a helper that uses a desktop's keyring may not work: brig then goes on without credentials.
  It reaches it over HTTPS only, unless the registry is on this host.
- It leaves out the image's devices and pipes, and ignores its user, working directory, command, entry point, ports and volumes: `brig run`'s command line says what runs.
- Images are pulled by brig, on the host: they aren't held to the sandbox's rules.
- It keeps images in `~/.local/share/brig`, or `$XDG_DATA_HOME/brig`, which only you reach, and mounts in no sandbox: each layer once, as a directory, whichever images have it.
  It mounts them with the host's overlayfs, which the store itself must not be on, as in a container without a volume.
  The sandbox never changes them.
  Root and a user can't share a store.
- [Without root](sandboxes.md#without-root), an image can't have files of users beyond the IDs that `/etc/subuid` and `/etc/subgid` give you.

## From a Dockerfile

`brig build NAME [CONTEXT]` builds an image, and `brig run --image NAME` runs a sandbox on it.

- An image's recipe is a directory with a Dockerfile, `~/.config/brig/images/NAME` or `/etc/brig/images/NAME`, which `brig run --image NAME` builds again before the sandbox starts, as far as it changed: edit it, and the next sandbox has your change.
  Without a recipe, `NAME` is the last image `brig build NAME` made, or else a registry's.
- `RUN` steps run in sandboxes, as root in gVisor's kernel, not the host's.
  Their network leads only to brig, which holds them to `brig build`'s rules (`--default`, `--allow-tcp` and `--allow-http`), and logs what they do; for a recipe that `brig run` builds, the rules are the defaults.
  `--header` gives their requests a credential, which they never see, and no layer gets.
- `FROM` and `COPY --from` pull from any registry with Docker's credentials, as `docker build` does: read a Dockerfile that an agent wrote.
- What the steps say goes to your terminal as it is, with any escape sequence.
- A build argument isn't in the image's environment, but a `RUN` step may write it in a layer: give no credential that way.
- brig does a step again when its instruction, its arguments, the image so far, or the files it copies change, or with `--no-cache`: not when what it had from the network does, nor when the rules do.
  It pulls the base image again with `--pull`.

brig has a part of what Dockerfiles have, and refuses the rest rather than build something else:

- `FROM`, with an image, a stage or `scratch`, `ARG`, `ENV`, `WORKDIR`, `USER` and `SHELL`;
- `RUN`, in shell or exec form, and with heredocs, but none of its options, such as `--mount`;
- `COPY` and `ADD`, with `--chown`, `--chmod` (octal) and `--from`, wildcards, heredocs and `.dockerignore`.
  What they copy is in the context, where links resolve, never elsewhere on the host.
  `ADD` extracts tar archives, compressed with gzip, bzip2 or not, and fetches no URL: `RUN` does, held to the rules;
- `USER` and `WORKDIR` are for the build's steps only: `brig run` runs its command as the sandbox's root, in `--dir`;
- it ignores `CMD`, `ENTRYPOINT`, `EXPOSE`, `VOLUME`, `LABEL`, `STOPSIGNAL` and `HEALTHCHECK`.
