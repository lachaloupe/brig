# Development

Nothing is installed on the host: only Docker and make are needed.
Go runs in a `golang` container.
brig runs in the `brig` image, a privileged container standing in for the machine brig will run on.

```sh
make image           # once, and after changing the Dockerfile
make -j4 lint        # commit messages, shell scripts, generated files, Go code, known vulnerabilities
make test            # unit tests, with the race detector
make -j4 e2e         # end-to-end checks in the brig image: e2e/*.sh
make cover           # the coverage of the two together, against the floors in ci/coverage.sh
make generate        # after changing a command's arguments
```

The CLI is built with [lachaloupe/cli](https://github.com/lachaloupe/cli): each command's flags come from its handler's argument struct, and `cligen` writes `cmd/brig/main.cli.go` from it.
