#!/bin/sh
# Checks what the sandbox reaches: everything by default, but nothing at a local address unless a rule names its host.
# It needs the internet (example.com, github.com).
. /e2e/lib.sh

# Local services: bench, which rules name, and the host's own address on a network.
mkdir -p /srv && echo local >/srv/index.html
busybox-extras httpd -p 8080 -h /srv
echo '127.0.0.1 bench a.bench' >>/etc/hosts
own=$(ip -o -4 addr show dev eth0 | awk '{split($4, a, "/"); print a[1]}')
log=/tmp/brig.log

echo '== by default'
run() {
	want=$1 name=$2
	shift 2
	has "$want" "$name" brig run --log $log --log-format json "$@"
}
run 200 'https' curl -sS -o /dev/null -w '%{http_code}' https://example.com/
run SSH-2.0 'another port' sh -c 'nc -w5 github.com 22 </dev/null | head -n 1'
run 'resolve host' 'no such name' curl -sS https://nonexistent.invalid/
run 'connect to' 'a service of the host, by name' curl -sS -m 10 http://bench:8080/
run 'connect to' "the host's address" curl -sS -m 10 "http://$own:8080/"
run 'connect to' 'the metadata service' curl -sS -m 10 http://169.254.169.254/latest/meta-data/
run 'connection refused' 'UDP' dig +time=1 +tries=1 @1.1.1.1 example.com
run '198.18.0.1' 'a synthetic address' dig +short example.com
run 'Read-only' 'resolv.conf' sh -c 'echo x >/etc/resolv.conf'
# shellcheck disable=SC2016
run ' 2 ' "only eth0 and loopback" sh -c 'echo " $(grep -c : /proc/net/dev) "'
has '"msg":"sandbox start"' 'log: start' cat $log
has '"host":"example.com","port":443,"reason":"default","decision":"pass"' 'log: a connection' cat $log
has '"msg":"tcp closed"' 'log: its bytes' cat $log
has '"error":"dial tcp 127.0.0.1:8080: 127.0.0.1 is a local address' 'log: a local address' cat $log
has '"msg":"sandbox end"' 'log: end' cat $log
has '600' "log: only its owner's" stat -c %a $log
refused 'must not reach' 'a mount that holds the log' brig run --log $log --mount /tmp true

echo '== rules'
has local 'a rule names the host' brig run --allow-tcp bench:8080 curl -sS http://bench:8080/
has 'connect to' 'a rule names others with it' brig run --allow-tcp '*.bench:8080' curl -sS -m 10 http://a.bench:8080/
has 'connect to' 'a rule names another port' brig run --allow-tcp bench:8081 curl -sS -m 10 http://bench:8080/
has local 'default deny: a rule' brig run --default deny --allow-tcp bench:8080 curl -sS http://bench:8080/
has 'resolve host' 'default deny: no rule' brig run --default deny curl -sS https://example.com/
has 'connect to' 'default deny: an address' brig run --default deny curl -sS -m 10 http://1.1.1.1/
refused 'bad port' 'a bad rule' brig run --allow-tcp bench:http true

echo '== none'
has 'resolve host' 'no network' brig run --net none curl -sS https://example.com/
ok 'nothing left mounted' sh -c '! grep /run/brig /proc/mounts'
finish
