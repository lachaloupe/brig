# How the network works

Every connection a sandbox opens, from any tool, lands in brig, with nothing configured in the sandbox but its network: brig decides what each one becomes.

## The link

brig makes a network namespace, mounted in its working directory, with a TAP device, `eth0`, gives it the sandbox's address and route, and runs runsc in it with `--network=sandbox`.
gVisor takes the interface as its own and sends Ethernet frames on it.
brig holds the TAP's descriptor, and reads the frames into a TCP/IP stack of its own, gVisor's netstack (package [internal/gateway](../internal/gateway)).
Nothing in the sandbox knows: any root filesystem works as it is, and the sandbox's root can't change how its network is wired, since it only ever sees `eth0`.

- The sandbox is `10.10.0.2/24`; its default route and DNS server are the gateway, `10.10.0.1`.
  `/etc/resolv.conf` is mounted read-only.
- The link's MTU is 65000: every packet costs a system call or two on its way to the gateway, and nothing on the link fragments.
  brig's own connections out use the host's MTU.
- The namespace is gone when the sandbox ends, also when its command fails.

It costs root on the host, to make the namespace and the TAP device, which runsc needs anyway, and `ip` from iproute2.

## DNS

The gateway answers DNS.
For each name, brig asks the decider (`dns`); a name it allows, and that the host's DNS finds, gets a synthetic address from `198.18.0.0/15` (reserved for benchmarks), the same one for as long as the sandbox runs.
Other names don't exist (NXDOMAIN), and no name has an IPv6 address.
The sandbox never learns a real address.

## TCP

The gateway's stack is promiscuous: it takes a connection to any address.
A synthetic address says which name the connection is for, whatever its protocol, TLS or not; an address the sandbox dialed without DNS is just that address.
brig decides on the connection, by its name and port, while the sandbox's SYN waits:

- **deny**: the sandbox gets a reset;
- **pass**: brig resolves the name with the host's DNS, dials it, and splices the two connections;
- **http**, **https** or **ssh**: brig serves the connection itself.

A name of `--socket`'s leads to its Unix socket instead of what the host's DNS finds: the sandbox itself has none of the host's, and gVisor lets it connect to none in a mount.

With `--actions`, `brig.internal` is brig itself, on port 80: it serves the [actions](actions.md) there, and asks the decider about each call, not about the connection.

## HTTP and HTTPS

For HTTPS, brig ends the TLS with a certificate for the name, from the sandbox's CA (package [internal/proxy](../internal/proxy)).
It asks the decider about each request, and makes the allowed ones itself, over HTTP/2 or HTTP/1.1, on connections of its own, which no other connection of the sandbox's shares.
Responses stream as they come.

## SSH

brig is the SSH server, with a host key that the sandbox's SSH CA signed for the name.
It asks the decider about each command, shell, subsystem and forward, and asks the real server for the allowed ones, on a connection of its own.

## Why TAP

The alternative is a TUN device in gVisor's network stack, under a forwarder in the sandbox that passes its packets to brig.
TAP has 2.5 times its throughput, less latency, and needs nothing in the sandbox: no forwarder, no socket from the host, no tool in the image.
