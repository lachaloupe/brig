# Images

`brig run --image alpine:3` runs a sandbox on an image from a registry, for this host's platform, with the image's environment.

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
  It reaches it over HTTPS only, unless the registry is on this host.
- It keeps images in `~/.local/share/brig`, or `$XDG_DATA_HOME/brig`, which only root reaches, and mounts in no sandbox: each layer once, as a directory, whichever images have it.
  It mounts them with the host's overlayfs, which the store itself must not be on, as in a container without a volume.
  The sandbox never changes them.
- It leaves out the image's devices and pipes, and ignores its user, working directory, command, entry point, ports and volumes: `brig run`'s command line says what runs.
- Images are pulled by brig, on the host: they aren't held to the sandbox's rules.
