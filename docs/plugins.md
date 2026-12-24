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

An SSH command's input only comes once the command runs: the decider is asked about the command, then again about what the plugin reads in its input, before the server gets any of it.

Plugins see the requests that brig inspects, as it does by default on ports 443 and 80.

## Git

`brig-git` says what git's requests are, over HTTP and SSH, on the repository `resource`:

- `fetch`, for a clone or a fetch;
- `receive-pack`, for the start of a push, which changes nothing yet;
- `push`, with the refs it updates in `data.updates`: `ref`, `old`, `new`, `create` and `delete`; and its `data.capabilities`.

```yaml
rules:
  - name: the git server
    when: op.kind in ["dns", "tcp"] && op.host == "git.example.com" && op.port in [0, 22]
    inspect: ssh
  - name: push to agent/ branches only
    when: op.kind == "ssh" && op.host == "git.example.com" && op.api.action == "push"
    allow: op.api.data.updates.all(u, u.ref.startsWith("refs/heads/agent/") && !u.delete)
  - name: git only
    when: op.kind == "ssh" && op.host == "git.example.com"
    allow: op.api.plugin == "git"
```

- List what to allow, as the last rule does, rather than what to refuse: a server may have other ways to change a ref, such as its web API, or other spellings of a repository, such as its case or without `.git`.
- brig sees which commits a push moves a ref from and to, not whether it is forced.
- `"push-options" in op.api.data.capabilities` says a push has options, which some servers take as commands, such as GitLab's to open a merge request: the plugin doesn't read them.
- It refuses signed pushes.

## AWS

`brig-aws` signs the sandbox's requests to AWS again (SigV4), over HTTPS, with the credentials in its environment: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`.
It says the `service`, `region` and `action` of each, and for S3 the `resource`, and the source of a copy in `data.copy_source`:

```yaml
rules:
  - name: S3
    when: op.kind in ["dns", "tcp"] && op.host == "reports.s3.eu-west-1.amazonaws.com" && op.port in [0, 443]
  - name: read the reports
    when: op.kind == "http" && op.host == "reports.s3.eu-west-1.amazonaws.com"
    allow: op.api.signer == "aws" && op.api.action in ["GetObject", "ListObjectsV2"]
```

- The action comes from `X-Amz-Target` (as for DynamoDB), `Action` (as for STS and EC2), the path of RPCv2 CBOR services, and what S3's requests are.
  It is empty where the plugin can't tell, as for the services whose method and path say it, such as Lambda: list the actions to allow, rather than those to refuse.
- It signs only for the services' own endpoints, not for what their customers run under `amazonaws.com`, such as an API Gateway, a load balancer or an OpenSearch cluster.
- It refuses a request that says in two ways what it is, that is signed in its URL, in another way than SigV4, or whose body is signed in chunks.
- It leaves a request that isn't signed as it is, such as one for a public object, with an empty `op.api.signer`: it may go to anyone's bucket.
- Some actions give the sandbox credentials that work outside it, such as STS's `AssumeRole` and `GetSessionToken`.
  What the credentials may do is the last word: give brig those of a role with only what the sandbox needs.
