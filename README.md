# brig

brig runs coding agents in gVisor sandboxes, and decides what each of their requests may do outside them.

```sh
curl -fsSL https://raw.githubusercontent.com/lachaloupe/brig/main/install.sh | sh
sudo brig run claude
```

runs [Claude Code](docs/claude.md) in the current directory, the only one of yours it sees, with credentials that only brig has.

`brig upgrade` installs brig's latest release, if brig's release key signed it, and `brig install claude` then the profile as that release has it, with its version of Claude Code.

It is in development: see [sandboxes](docs/sandboxes.md), their [images](docs/images.md) and their [network](docs/network.md), [deciders](docs/deciders.md), [plugins](docs/plugins.md), OAuth tokens and [actions](docs/actions.md), for what it does so far, and [development](docs/development.md) to try it.
