# Plugins

brig knows HTTP and SSH, but no API: plugins do, each in a process of its own that brig runs, and talks to on its stdin and stdout.

- A plugin says what a request is, for the [decider](deciders.md), in `op.api`: its `service`, `region`, `action`, `resource`, and anything else in `data`.
  It may read the start of the request's body first, up to 1 MiB: the server gets nothing until the decider allows the request.
- A plugin may sign the allowed requests to its hosts, with credentials that only it holds, from its environment.
  The sandbox's tools sign with placeholders, which the plugin gives as variables for the sandbox, and the plugin signs again.

`--plugin PATH`, once or more, runs one, and `--plugin PATH@sha256:HEX` only an executable of that digest, which must not be a script.
brig runs what it read and checked, whatever becomes of the file, and logs its digest.

The first plugin that says what a request is wins, those that sign for its host before the others, and so does the first that signs, `--header` before the others.
brig refuses a request that a plugin fails on.

[api/plugin](../api/plugin/protocol.go) has the protocol, and serves it for a plugin in Go:

```go
func main() { plugin.Main(handler{}) }
```

Plugins see the requests that brig inspects, as it does by default on ports 443 and 80.
