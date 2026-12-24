# Deciders

brig decodes the sandbox's traffic into operations, asks a decider about each, waits for its decision, carries it out, and logs it.
The `--allow-*` rules are its built-in decider (see [network](network.md)).

An operation is `dns` (a name), `tcp` (a connection), `http` (a request on a connection brig inspects), `ssh` (a command, shell, subsystem or forward), `action` (a call of an [action](actions.md)) or `sandbox` (a [sandbox](sandboxes.md#sandboxes-that-start-sandboxes) that the sandbox starts).
[api/decide](../api/decide/decide.go) says what each has.

## A decider of your own

`--decider SOCKET` has brig ask the process that listens on a Unix socket, instead of the `--allow-*` rules and `--default`.
The protocol is JSON, one message per line (see [api/decide](../api/decide/socket.go), whose `Serve` a decider in Go may use):

```
brig    → {"version":1,"type":"decide","op":{"id":"12","sandbox":"brig-…","kind":"http","host":"example.com","port":443,"http":{"method":"DELETE","scheme":"https","path":"/x",…}}}
decider → {"id":"12","decision":{"allow":true,"reason":"a change, once"}}
brig    → {"version":1,"type":"done","op":{…},"result":{"status":405,"sent":0,"received":558,"duration_ms":16}}
```

- A decision may have brig inspect a connection (`inspect`: `http`, `https` or `ssh`), and reach a local address (`local`).
- brig says what came of what the decider allowed, so that it may keep state: allow a call once, or a budget of them.
- The decider may answer in any order.
  brig refuses what it doesn't answer within 5 minutes, then says it is done, with an error; and everything while it can't reach it.
- If the connection breaks, brig connects again, but doesn't say what came of the operations before.
- Refuse the operations of a `version` you don't know, and the kinds: later versions of brig may have more.
- An SSH command of plain words comes with them (`argv`), and goes to the server as those words; any other comes with `argv_error`, and goes as it is if allowed.
- A sandbox that another started has `parents`, that one's ID, then its parent's, up to the one that `brig run` started: count by the last, as `once` does, what a sandbox may do only so many times.
- Requests' bodies come only if a rule in `--rules` looks at them.

[examples/once](../examples/once/main.go) lets a sandbox read anything over HTTPS, but make each change only once:

```sh
once /run/once.sock &
brig run --decider /run/once.sock
```

## Rules as expressions

`--rules FILE` decides with rules in [CEL](https://cel.dev) on each operation, `op`, before `--decider` or the `--allow-*` rules:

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

- The first rule whose `when` is true decides; if there is none, `--decider`, or the `--allow-*` rules and `--default`, do.
- `allow` says whether the rule allows the operation: it does if left out.
- `inspect` says how brig takes a connection the rule allows: `http`, `https`, `ssh`, or `pass`, which lets it through as it is.
  By default, it is `https` on port 443, `http` on port 80, and `pass` on others: a rule on a host's requests holds only if the rule that allows its connections says which ports, as above (a `dns` operation's `op.port` is 0).
- `local: true` lets brig connect to a local address for what the rule allows.
  On a connection brig inspects, each request needs it, not the connection.

`op.api` is what a [plugin](plugins.md) says a request is, such as an API's `action` and `resource`; they are empty if none does.

An expression that fails refuses the operation, and the log says why, since the sandbox may have made it fail:

- start a `when` with the kind it is about, as `op.http` is there for `http` only, `op.ssh` for `ssh`, and `op.action` for `action`;
- `op.http.?json.?x.orValue(false)` reads a field that may not be there.

`op.http.json` is the request's body, whatever its `Content-Type` says.
An expression that looks at it fails, and so refuses the request, if the body is over 1 MiB, isn't JSON, or has a key twice, even but for case, since servers differ on which they take.
brig reads the bodies of all requests if a rule looks at one, which holds up those that stream.

List what a rule allows rather than what it refuses: a server may have a field, or a spelling of a path, that you didn't think of.
CEL's extensions for strings, lists and sets are there, and an expression's evaluation is bounded.
