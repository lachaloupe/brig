# Network

The sandbox's network leads only to brig: its other end is a TCP/IP stack in brig's process (see [how the network works](how-the-network-works.md)).
brig answers DNS: each name gets a synthetic address, which tells brig which name each connection is for.
It decides on each name and each connection, by rules:

- **`--allow-tcp host:port`**, once or more, lets the connections to a host and port through as they are.
  `host` is a name, `*.name` for the names under it, an IP address or `*`, and `port` a port or `*`.
- **`--default`** decides on what no rule names: `allow` (the default) or `deny`.

A name that the sandbox may not connect to on any port doesn't exist for it, nor one that the host's DNS doesn't find.
Other UDP than DNS goes nowhere: clients that try HTTP/3 fall back to HTTP/2.

## Local addresses

Nothing reaches a local address, checked on the address brig connects to, after DNS:

- loopback, private, link-local (such as a cloud's metadata service), carrier-grade NAT (such as a tailnet) and reserved addresses, and the IPv6 addresses that stand for them;
- the host's own addresses, and those of the networks it is on, even public ones.
  brig can't know a public address that a router or a cloud translates to the host's: have a firewall refuse what must not come from it.

Only a rule that names a single host lets brig connect to it at a local address, on the port it names, such as `--allow-tcp db.internal:5432`: not `*`, nor `*.name`, as anyone who has a name under it may have it lead there.
A name leads where its DNS says: whoever controls the DNS of a host you name may have it lead to a local address too.

## Limits

A sandbox has at most 4096 connections open at once: brig resets more.

## Audit log

brig logs the sandbox's activity, with its decisions, to stderr or `--log FILE`, as text or, with `--log-format json`, one object per line:

- the sandbox's start, with its command and its rules, and its end, with its exit status;
- each name it looks up, and each connection it opens, with what became of it (`deny` or `pass`) and, once it closed, its bytes.

Use `--log` for an audit: on stderr, the sandbox's own output may be mixed with the log, and look like it.
The log has the command's arguments as they are, and only its owner reads the file brig makes.

Every entry has the time, the sandbox's ID, and the operation's ID (`op`) and what decided (`reason`): `rule` or `default`.

```
time=2026-12-23T18:18:23.055Z level=INFO msg=dns sandbox=brig-6932c4988ab39b4c op=1 name=example.com reason=default decision=allow addr=198.18.0.1
time=2026-12-23T18:18:23.198Z level=INFO msg=tcp sandbox=brig-6932c4988ab39b4c op=3 host=example.com port=443 reason=default decision=pass
```
