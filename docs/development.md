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
- `internal/workdir`: brig's working files, in `/run/brig`.
- `e2e/`: end-to-end checks, run by `make e2e`.
