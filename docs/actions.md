# Actions

An action is an operation that the sandbox asks brig for by name, with arguments, and that brig does itself, with its own credentials: an SSH command of exact words, an HTTP request, or a sandbox with rights of its own.
The sandbox says what it wants; the action, which it can't change, makes the request.
Prefer an action to an SSH rule, or to a rule on a request's body, for what matters: there is nothing to parse, and so nothing to hide in an encoding.

`--actions FILE`, once or more, declares them:

```yaml
actions:
  restart:
    description: Restart a service on a web host.
    params:
      host:    {enum: [web1, web2]}
      service: {enum: [nginx, app]}
    ssh: {to: "deploy@{host}", argv: [sudo, systemctl, restart, "{service}"]}

  install:
    description: Install packages on web1.
    params:
      packages: {type: array, items: {enum: [nginx, curl, jq]}, minItems: 1}
    ssh: {to: root@web1, argv: [apt-get, install, -y, --, "{packages...}"]}

  open-pr:
    description: Open a pull request from the agent's branch.
    params:
      title:  {maxLength: 200}
      branch: {pattern: "agent/[a-z0-9-]+"}
    http:
      url: https://api.github.com/repos/acme/app/pulls
      json: {title: "{title}", head: "{branch}", base: main}
```

## Parameters

A parameter is a JSON Schema, of a few keywords: `type` (string by default, integer, number, boolean or array), `description`, `enum`, `pattern`, `minLength`, `maxLength`, `minimum`, `maximum`, `items`, `minItems` and `maxItems`; and `optional: true`, for one that may be left out.
A `pattern` must match the whole argument.

`{name}` is an argument, in:

- a word of `argv`, which the server's shell gets quoted, as one word; `{name...}`, as a whole word, is an array's items, each a word.
  An argument that starts a word can't start with `-`, and be an option, unless its parameter has a `pattern`, an `enum` or a `minimum`: see that they leave out the options you don't want.
- `url`, escaped, so that it stays one query value, or in one path segment: brig refuses an empty one there, and any that a server could take for `.` or `..`.
- the values of `header`, `form` and `json`, where a string that is only `{name}` is the argument, of its type.

Only a parameter with an `enum` may say which server.
An optional argument that isn't given is nothing where it is all there is, a word, a JSON value or a form's field, and empty elsewhere.

## What they do

- `ssh` runs `argv` on the server `to`, `USER@HOST[:PORT]`, with brig's SSH credentials, as for [`--allow-ssh`](network.md), and may give it `stdin`.
  With `script`, the server's `sh` runs that script, as it is, with `argv` as its arguments (`$1`, ...): the logic is yours, and the sandbox's arguments are only data.
- `http` makes the request, signed by the plugin that signs for its host, if any (`--header`, `--plugin`).
  Its `method` is `GET`, or `POST` with a body, unless it says otherwise.
  It follows no redirect.
- `sandbox: {profile: NAME, args: [...]}` runs a sandbox of a [profile](sandboxes.md#profiles), as `brig run NAME` would, with `args`, as `argv`'s, after the profile's command: with the profile's rights, which are yours to give, not the caller's.
  With `background: true`, it answers at once, with an ID for `sandbox-status` and `sandbox-stop` (see [below](#sandboxes-with-rights-of-their-own)).
- `timeout` is how long an action may take, 5 minutes by default.
  It ends too if the sandbox stops waiting for it, which doesn't undo what it did, nor stop what a server still does: have a long command limit itself, with `timeout`.

The servers are yours: brig connects to them even at a local address.
What they answer goes to the sandbox: one that repeats a request's headers gives it the credential.

## Sandboxes with rights of their own

An agent that must not reach a database may ask for a report on it, that another sandbox makes:

```yaml
actions:
  report:
    description: Make the sales report of a month.
    params:
      month: {pattern: "20[0-9]{2}-[01][0-9]"}
    sandbox: {profile: sales-report, args: ["{month}"]}
```

- The answer is the command's, as an SSH command's, or, if gVisor can't run it, what gVisor says.
  What brig itself says, such as why it couldn't make the sandbox, is in its log, with what the sandbox does, unless the profile has a `log` of its own.
- It ends with the sandbox that called the action, or, but in the background, when that one stops waiting for it, or at the action's `timeout`.
- `--action-sandboxes N` is how many run at once, 8 by default and 0 for none: with those that they start by actions of their own, whatever their profiles say in `action-sandboxes`.
  A sandbox that three others started one after the other starts none.
- What the caller may write to on the host, its mounts and those of the ones that started it, brig doesn't trust: it follows no link there to the profile's mounts, and refuses files of its own there, such as the profile's `log`, `rules` or `plugin`.
  The profile may mount the same directories, and then what its sandbox reads there is the caller's to choose.

## For the sandbox

The sandbox finds the actions at `http://brig.internal/`:

```sh
curl -sS http://brig.internal/actions                # the actions, and the JSON Schemas of their arguments
curl -sS http://brig.internal/actions/restart -d '{"host": "web1", "service": "nginx"}'
claude mcp add --transport http brig http://brig.internal/mcp
```

A call answers with what came of it: `ok`, and a command's `exit_status`, `stdout` and `stderr`, or an HTTP response's `status`, `content_type` and `body`, up to 1 MiB of each.
When brig can't do it, brig's log says why, not the answer.

With `--children`, or an action that starts sandboxes, brig has actions of its own there, `sandbox-start`, `sandbox-status` and `sandbox-stop` (see [sandboxes](sandboxes.md#sandboxes-that-start-sandboxes)), which need no grant.

The `--allow-*` rules and `--default` allow every action, as declared.
Rules as expressions and [deciders](deciders.md) may decide otherwise, on `op.action.name` and `op.action.args`.

## Grants

`--grants FILE` says which actions the sandbox may call, with what arguments, for how long, and how many times; without it, every one.

```yaml
grants:
  - name: install tools
    actions: [install]
    args: {packages: [curl, jq]}
    for: 1h
    times: 3
  - name: inspect web1 today
    actions: ["system-*"]
    until: 2027-01-01T00:00:00Z
  - name: restart web1, but not its database
    actions: [restart]
    args: {host: web1}
    when: op.action.args.service != "db"
```

- `actions` are names, where `*` matches any characters, `?` one, and `[a-z]` one of those.
- `args` are the values that an argument may have: one, or a list; an array must have some items, and each be one of them.
  An argument that isn't given doesn't match.
- `when` is an expression on `op`, as in the [rules](deciders.md).
- `for` lasts from when brig first reads the grant, `until` is when it ends, and `times` is how many calls it allows.
  A call counts even if it fails, as it may have done some of its work.
  brig counts by the grant's name, for each `brig run`: a grant whose terms you change keeps its count, and its start, and one with a new name starts again.

The first grant that isn't over and allows a call counts it; the rules and the decider still decide on it after.
The sandbox sees only the actions of grants that aren't over.

brig reads the file again when it changes, so that you can grant, extend or revoke while the sandbox runs.
A file that brig can't read refuses every action: replace it whole, with a rename, as most editors do, rather than write in it.

## The log

The log has each call, with its arguments and what it does:

```
level=INFO msg=action action=restart op=2 args="{\"host\":\"web1\",\"service\":\"nginx\"}" does="deploy@web1 sudo systemctl restart nginx" reason=action decision=allow
```

A script is there by its digest.

## Examples

- [apt on another host](../examples/actions/apt.yaml): update its package lists, and install packages and add repositories of a few, as root, without the agent being root there.
  An SSH rule such as `root@web1 exec apt-get install -y **` would let the agent add apt's options, such as `-o APT::Update::Pre-Invoke::=CMD`, which runs anything as root.
- [Inspecting another host as root, through a view](../examples/actions/inspect.yaml): read, list, find and search its system's files but not its homes, or its homes and nothing else.
  The script checks what it opened, not the path it was given, so symlinks, `..`, and files swapped while it looks lead nowhere the view doesn't show.
  A home's file hard-linked elsewhere, or users' data in other places, such as `/tmp`, are the system's to it.
