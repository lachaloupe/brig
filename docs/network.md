# Network

The sandbox's network leads only to brig: its other end is a TCP/IP stack in brig's process (see [how the network works](how-the-network-works.md)).
brig answers DNS: each name gets a synthetic address, which tells brig which name each connection is for.
It decides on each name, connection and HTTP request, by rules:

- **`--allow-http 'METHODS URL'`**, once or more, has brig inspect the connections to a host and port, and check each request on them (see [HTTP rules](#http-rules)).
- **`--allow-tcp host:port`**, once or more, lets the connections to a host and port through as they are.
  `host` is a name, `*.name` for the names under it, an IP address or `*`, and `port` a port or `*`.
  An HTTP rule for the same host and port wins.
- **`--default`** decides on what no rule names: `allow` (the default) or `deny`.
  brig inspects what it allows by default on ports 443 and 80, as HTTPS and HTTP, so that each request is in the log; other ports pass as they are.
  To hold a sandbox to its rules, use `deny`: with `allow`, a rule holds only its own host and port.

A name that the sandbox may not connect to on any port doesn't exist for it, nor one that the host's DNS doesn't find.
Other UDP than DNS goes nowhere: clients that try HTTP/3 fall back to HTTP/2.

## HTTP rules

`METHODS` is a method, several separated by commas, or `*`.
`URL` is `http` or `https`, a host as in `--allow-tcp`, a port if it isn't the scheme's, and a path, where `*` matches within a segment and `**` across segments; no path is any path.
The query isn't matched.

```sh
# Clone lachaloupe's repositories, but don't push, nor clone anyone else's.
brig run --default deny \
	--allow-http 'GET https://github.com/lachaloupe/*/info/refs' \
	--allow-http 'POST https://github.com/lachaloupe/*/git-upload-pack' \
	git clone https://github.com/lachaloupe/brig
```

brig, the rules and the server see the same request:

- its `Host` must be the connection's (status 421 otherwise), and so must the TLS server name, or the handshake fails;
- its path has no dot segment, even escaped (status 400), and brig takes off the escapes it doesn't need;
- `*` doesn't match an escaped `/`, a `;`, nor, as a whole segment, an empty one;
- it has none of the headers known to have servers take another method or path, such as `X-HTTP-Method-Override` (status 400);
- brig drops its offers to switch to another protocol than WebSocket.

A server may still take the method or the path from elsewhere, such as a `_method` in the query or the body: allow a `POST` only where any would do.

A request the rules refuse gets status 403, and one whose server doesn't answer 502: the log says why.

## Certificates

Every sandbox has its own CA, made when it starts, whose keys exist only in brig's memory.
The sandbox trusts it, then the host's CAs, for connections that pass as they are: `/etc/ssl/certs/ca-certificates.crt` is mounted with both, and `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `PIP_CERT` point at it.
brig checks the servers' certificates against the host's CAs.
A tool that pins certificates, or has CAs of its own and ignores these variables, fails: `--allow-tcp host:443` lets its connections pass as they are.

## Local addresses

Nothing reaches a local address, checked on the address brig connects to, after DNS:

- loopback, private, link-local (such as a cloud's metadata service), carrier-grade NAT (such as a tailnet) and reserved addresses, and the IPv6 addresses that stand for them;
- the host's own addresses, and those of the networks it is on, even public ones.
  brig can't know a public address that a router or a cloud translates to the host's: have a firewall refuse what must not come from it.

Only a rule that names a single host lets brig connect to it at a local address, on the port it names, such as `--allow-tcp db.internal:5432`: not `*`, nor `*.name`, as anyone who has a name under it may have it lead there.
For HTTP, it is the rule that allows the request that must name the host.
A name leads where its DNS says: whoever controls the DNS of a host you name may have it lead to a local address too.

## Limits

A sandbox has at most 4096 connections open at once, and 4096 HTTP requests: brig resets more connections, and answers more requests with status 503.

## Audit log

brig logs the sandbox's activity, with its decisions, to stderr or `--log FILE`, as text or, with `--log-format json`, one object per line:

- the sandbox's start, with its command and its rules, and its end, with its exit status;
- each name it looks up, and each connection it opens, with what became of it (`deny`, `pass`, `http` or `https`) and, once one that passed closed, its bytes;
- each HTTP request, once it ended, with its method, URL, status and the bytes of its body and its response's.

Use `--log` for an audit: on stderr, the sandbox's own output may be mixed with the log, and look like it.
The log has the command's arguments and the requests' URLs as they are, and only its owner reads the file brig makes.

Every entry has the time, the sandbox's ID, and the operation's ID (`op`) and what decided (`reason`), such as `rule` or `default`; what brig refuses before it decides, such as a malformed path, has no `op`, and what isn't HTTP at all has no entry but its connection's.

```
time=2026-12-23T18:18:23.055Z level=INFO msg=dns sandbox=brig-6932c4988ab39b4c op=1 name=example.com reason=default decision=allow addr=198.18.0.1
time=2026-12-23T18:18:23.198Z level=INFO msg=tcp sandbox=brig-6932c4988ab39b4c op=3 host=example.com port=443 reason=default decision=https
time=2026-12-23T18:18:23.321Z level=INFO msg=http sandbox=brig-6932c4988ab39b4c method=GET url=https://example.com/ op=4 decision=allow reason=default status=200 sent=0 received=577 duration=66ms error=""
```
