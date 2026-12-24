# Network

The sandbox's network leads only to brig: its other end is a TCP/IP stack in brig's process (see [how the network works](how-the-network-works.md)).
brig answers DNS: each name gets a synthetic address, which tells brig which name each connection is for.
It decides on each name, connection, and HTTP or SSH request, by rules:

- **`--allow-http 'METHODS URL'`**, once or more, has brig inspect the connections to a host and port, and check each request on them (see [HTTP rules](#http-rules)).
- **`--allow-ssh 'USER@HOST[:PORT] REQUEST'`**, once or more, does the same for SSH (see [SSH rules](#ssh-rules)).
- **`--allow-tcp host:port`**, once or more, lets the connections to a host and port through as they are.
  `host` is a name, `*.name` for the names under it, an IP address or `*`, and `port` a port or `*`.
  An HTTP or SSH rule for the same host and port wins.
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
- brig drops its offers to switch to another protocol than WebSocket, but for TCP on a [Unix socket](#unix-sockets).

A server may still take the method or the path from elsewhere, such as a `_method` in the query or the body: allow a `POST` only where any would do.

A request the rules refuse gets status 403, and one whose server doesn't answer 502: the log says why.

## SSH rules

`USER` is the user the sandbox logs in as, `*` for any that brig's keys let in, root too, `HOST` is as in `--allow-tcp`, and `PORT` 22 if the rule names none.
`REQUEST` is one of:

- `exec WORDS`: a command whose words match `WORDS`: in a word, `*` matches any characters but `/`, and `**` any at all, and the word `**` matches any number of words;
- `shell`: the user's login shell, which can run anything;
- `subsystem NAME`: a subsystem, such as `sftp`, which can read and write any of the user's files;
- `forward HOST:PORT`: a TCP connection from the server, as `ssh -L` and `ssh -W` ask.

```sh
# Restart nginx on web1 and read its logs, as deploy, and clone (not push) one repository.
brig run --default deny \
	--allow-ssh 'deploy@web1 exec systemctl restart nginx' \
	--allow-ssh 'deploy@web1 exec journalctl -u nginx **' \
	--allow-ssh 'git@github.com exec git-upload-pack lachaloupe/brig.git'
```

brig is the SSH server for the host and port an SSH rule names.
The sandbox logs in without credentials, as any user, and brig logs in to the real server as that user with its own: the keys in `--ssh-key FILE`, and those of the agent at `--ssh-agent` (`$SSH_AUTH_SOCK` by default).
It offers all of these keys to each server a rule names, which learns the public ones: `--ssh-agent ''` leaves the agent's out.
brig checks the server's host key against `--ssh-known-hosts` (`~/.ssh/known_hosts` by default).

A command must be plain words, in quotes or not, as a POSIX shell splits them: anything the shell would expand or interpret is refused, such as `;`, `|`, `&`, `$`, globs, a leading `~`, or a variable set before the command.
The server gets exactly those words, quoted again, so that its shell runs what the rule saw, if the user's login shell there is a POSIX one (sh, bash, dash, zsh).
In a rule:

- a wildcard matches no word with `..` in its path, nor, at the start of a word, one that starts with `-`; the word `**` matches any words, options too;
- a command gets no terminal, on which many run a pager that runs other commands;
- what the command itself lets its arguments do is up to you: `exec git **` or `exec find **` can run anything.

git asks for `git-upload-pack 'brig.git'` for `git@host:brig.git`, and `'/brig.git'` for `ssh://git@host/brig.git`.

A refused command, shell or subsystem ends with brig's reason on stderr and the exit status 126.
The sandbox can't forward an agent, X11 or ports from the server (`ssh -R`), nor set environment variables.
Through a forward to an SSH server, as `ssh -J` asks, brig sees nothing of what the sandbox does there.

## Rules as expressions

`--rules FILE` decides before these rules, with expressions on anything brig knows of an operation, such as a request's JSON body: see [deciders](deciders.md).

## Unix sockets

`--socket NAME[:PORT]=PATH`, once or more, makes a Unix socket of the host's a host of the sandbox's network, on port 80 if it names none.
The rules decide on it as on any other host, and must name it, as for a local address: without one, the sandbox can't connect.
HTTP requests to it may switch to a TCP stream, as Docker's `attach` and `exec` do; brig sees nothing of what follows.

Docker's socket gives the host away to whoever may create the containers they like.
The rules in [examples/docker.yaml](../examples/docker.yaml) let the sandbox run `alpine`, without any mount, privilege or network, and nothing else of Docker's, not even pull it, so the host must have it:

```sh
brig run --default deny --socket docker.internal=/var/run/docker.sock --rules examples/docker.yaml --env DOCKER_HOST=tcp://docker.internal:80 \
	docker run --rm --network none alpine:3 echo hello
```

A container with a network has all of the host's, which brig sees nothing of, and any container runs on the host's kernel rather than in gVisor.
The sandbox may also start or attach to any other container of the host's whose ID it knows, which is why these rules don't let it list them.

## Credentials

`--header 'HOST NAME: VALUE'`, once or more, sets a header on the requests to a host that brig allows, instead of the sandbox's, which never sees it:

```sh
brig run --header 'api.github.com Authorization: Bearer $GITHUB_TOKEN'
```

`VALUE` may have variables of brig's environment: name one, in quotes, rather than write a credential that other users of the host see in brig's arguments.
The header goes over HTTPS only, or, for `http://HOST`, over plain HTTP too, and to any port of the host.
A server that repeats a request's headers in its response gives the sandbox the credential.
Other credentials take a [plugin](plugins.md).

## OAuth tokens

`--oauth 'URL HOST...'`, once or more, keeps the tokens of an OAuth token endpoint out of the sandbox: it logs in as it would, but gets stand-ins of them.

```sh
brig run --oauth 'https://platform.claude.com/v1/oauth/token api.anthropic.com' --vault ~/.local/state/brig/claude.json claude
```

- brig takes the tokens out of the endpoint's responses, the fields whose names end in `token`, and refuses a response it can't read.
  It also refuses requests to other spellings of the endpoint's path, and to paths under it.
- It puts an access token back in `Authorization`, in requests to the endpoint's server, and over HTTPS, on port 443, to the hosts named after it; and a refresh token in requests to the endpoint only.
  Elsewhere a stand-in is worth nothing.
  With an endpoint in `http`, whoever is on the way to its server may read the tokens.
- `--vault FILE` keeps the tokens for the next sandboxes, which may share it at once.
  They aren't encrypted: only the file's owner may read it.
  It has the last 16 logins of each endpoint.

What it doesn't keep from the sandbox:

- the login itself: the code that the sandbox exchanges for tokens, which it could send to someone who exchanges it first; hold its network to its rules, or log in before you trust it with anything from outside;
- ID tokens (`id_token`), which clients read, and secrets in fields of other names;
- the tokens, if the endpoint has another name, address or path that the rules allow, or a host of the tokens repeats a request's headers in its response.

## Certificates

Every sandbox has its own CAs, for HTTPS and for SSH, made when it starts, whose keys exist only in brig's memory.
The sandbox trusts the first, then the host's CAs, for connections that pass as they are: `/etc/ssl/certs/ca-certificates.crt` is mounted with both, and `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `PIP_CERT` point at it.
brig checks the servers' certificates against the host's CAs.
A tool that pins certificates, or has CAs of its own and ignores these variables, fails: `--allow-tcp host:443` lets its connections pass as they are.
`/etc/ssh/ssh_known_hosts` is mounted too, and trusts the SSH CA for every host.

## Local addresses

Nothing reaches a local address, checked on the address brig connects to, after DNS:

- loopback, private, link-local (such as a cloud's metadata service), carrier-grade NAT (such as a tailnet) and reserved addresses, and the IPv6 addresses that stand for them;
- the host's own addresses, and those of the networks it is on, even public ones.
  brig can't know a public address that a router or a cloud translates to the host's: have a firewall refuse what must not come from it.

Only a rule that names a single host lets brig connect to it at a local address, on the port it names, such as `--allow-tcp db.internal:5432`: not `*`, nor `*.name`, as anyone who has a name under it may have it lead there.
For HTTP and SSH, it is the rule that allows the request that must name the host.
A name leads where its DNS says: whoever controls the DNS of a host you name may have it lead to a local address too.

## Limits

A sandbox has at most 4096 connections open at once, 4096 HTTP requests, and 256 SSH commands and forwards: brig resets more connections, answers more requests with status 503, and refuses more SSH channels.

## Audit log

brig logs the sandbox's activity, with its decisions, to stderr or `--log FILE`, as text or, with `--log-format json`, one object per line:

- the sandbox's start, with its command and its rules, and its end, with its exit status;
- each name it looks up, and each connection it opens, with what became of it (`deny`, `pass`, `http`, `https` or `ssh`) and, once one that passed closed, its bytes;
- each HTTP request, once it ended, with its method, URL, status and the bytes of its body and its response's;
- each SSH request, once it ended, with its user, command, exit status and bytes.

Use `--log` for an audit: on stderr, the sandbox's own output may be mixed with the log, and look like it.
The log has the command's arguments and the requests' URLs as they are, and only its owner reads the file brig makes.

Every entry has the time, the sandbox's ID, and the operation's ID (`op`) and what decided (`reason`), such as `rule`, `default` or the name of a [rule as an expression](deciders.md); what brig refuses before it decides, such as a malformed path, has no `op`, and what isn't HTTP at all has no entry but its connection's.

```
time=2026-12-23T18:18:23.055Z level=INFO msg=dns sandbox=brig-6932c4988ab39b4c op=1 name=example.com reason=default decision=allow addr=198.18.0.1
time=2026-12-23T18:18:23.198Z level=INFO msg=tcp sandbox=brig-6932c4988ab39b4c op=3 host=example.com port=443 reason=default decision=https
time=2026-12-23T18:18:23.321Z level=INFO msg=http sandbox=brig-6932c4988ab39b4c method=GET url=https://example.com/ op=4 decision=allow reason=default status=200 sent=0 received=577 duration=66ms error=""
```
