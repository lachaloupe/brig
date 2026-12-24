# Deciders

brig decodes the sandbox's traffic into operations, asks a decider about each, waits for its decision, carries it out, and logs it.
The `--allow-*` rules are its built-in decider (see [network](network.md)).

An operation is `dns` (a name), `tcp` (a connection), `http` (a request on a connection brig inspects) or `ssh` (a command, shell, subsystem or forward).
[api/decide](../api/decide/decide.go) says what each has.

## Rules as expressions

`--rules FILE` decides with rules in [CEL](https://cel.dev) on each operation, `op`, before the `--allow-*` rules:

```yaml
rules:
  - name: prod, inspected
    when: op.kind in ["dns", "tcp"] && op.host == "api.prod.example.com" && op.port in [0, 443]

  - name: reads only, on prod
    when: op.kind == "http" && op.host == "api.prod.example.com"
    allow: op.http.method in ["GET", "HEAD"]

  - name: the database
    when: op.kind in ["dns", "tcp"] && op.host == "db.internal" && op.port in [0, 5432]
    local: true

  - name: only alpine containers, with nothing else set
    when: op.kind == "http" && op.host == "docker.internal" && op.http.path == "/v1.51/containers/create"
    allow: op.http.json.all(k, k in ["Image", "Cmd"]) && op.http.json.Image == "alpine:3"
```

- The first rule whose `when` is true decides; if there is none, the `--allow-*` rules and `--default` do.
- `allow` says whether the rule allows the operation: it does if left out.
- `inspect` says how brig takes a connection the rule allows: `http`, `https`, `ssh`, or `pass`, which lets it through as it is.
  By default, it is `https` on port 443, `http` on port 80, and `pass` on others: a rule on a host's requests holds only if the rule that allows its connections says which ports, as above (a `dns` operation's `op.port` is 0).
- `local: true` lets brig connect to a local address for what the rule allows.
  On a connection brig inspects, each request needs it, not the connection.

An expression that fails refuses the operation, and the log says why, since the sandbox may have made it fail:

- start a `when` with the kind it is about, as `op.http` is there for `http` only, and `op.ssh` for `ssh`;
- `op.http.?json.?x.orValue(false)` reads a field that may not be there.

`op.http.json` is the request's body, whatever its `Content-Type` says.
An expression that looks at it fails, and so refuses the request, if the body is over 1 MiB, isn't JSON, or has a key twice, even but for case, since servers differ on which they take.
brig reads the bodies of all requests if a rule looks at one, which holds up those that stream.

List what a rule allows rather than what it refuses: a server may have a field, or a spelling of a path, that you didn't think of.
CEL's extensions for strings, lists and sets are there, and an expression's evaluation is bounded.
