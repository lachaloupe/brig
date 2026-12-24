# Development

Nothing is installed on the host: only Docker and make are needed.
Go runs in a `golang` container.
brig runs in the `brig` image, a privileged container standing in for the machine brig will run on, which has gVisor's `runsc` and a root filesystem for the sandboxes (Alpine).

```sh
make image           # once, and after changing the Dockerfile
make run             # a shell in a new sandbox; ARGS='-- uname -a' runs a command instead
make -j4 lint        # commit messages, shell scripts, generated files, Go code, known vulnerabilities
make test            # unit tests, with the race detector
make -j4 e2e         # end-to-end checks in the brig image: e2e/*.sh
make cover           # the coverage of the two together, against the floors in ci/coverage.sh
make generate        # after changing a command's arguments
```

The CLI is built with [lachaloupe/cli](https://github.com/lachaloupe/cli): each command's flags come from its handler's argument struct, and `cligen` writes `cmd/brig/main.cli.go` from it.

## Layout

- `cmd/brig`: the CLI.
- `api/decide`: how brig asks what a sandbox may do.
- `internal/policy`: decides, by rules.
- `internal/sandbox`: runs a command in gVisor.
- `internal/gateway`: the other end of a sandbox's network (see [how the network works](how-the-network-works.md)).
- `internal/child`: the sandboxes that sandboxes start.
- `internal/image`: the images sandboxes run on.
- `internal/mount`: the host's files in a sandbox.
- `internal/release`: how releases are signed.
- `internal/workdir`: brig's working files, in `/run/brig`.
- `e2e/`: end-to-end checks, run by `make e2e`.

## Releases

A tag `v*` on GitHub makes a release, by [a workflow](../.github/workflows/release.yml): it runs the tests, `make dist` and `make sign`, and publishes `dist/`:

- `brig_linux_ARCH.tar.gz`: brig and its plugins, for `amd64` and `arm64`.
- `gvisor_VERSION_ARCH.tar.bz2`: the gVisor release that the `brig` image has, which the tests ran with.
- `VERSION`: the tag.
- `SHA256SUMS`, their digests, and `SHA256SUMS.sig`, its signature by the release key.

`make release-key` makes the release key: the public one in `internal/release/release.pub`, to commit, which is built into brig, and the private one in the secret `BRIG_RELEASE_KEY` of the repository's `release` environment, which only the job that signs has, for a tag `v*`.
Who may push such a tag may thus sign a release, or take the key: in the repository's settings, have a ruleset say who may, and the environment ask for an approval.

[install.sh](../install.sh) installs a release.
It checks the files against `SHA256SUMS`, but not its signature, as it comes from the same place as the files.
