#!/bin/sh
# Checks the connections brig inspects as HTTP and HTTPS: by default, and as rules say.
# It needs the internet (example.com).
. /e2e/lib.sh

mkdir -p /srv/a && echo local >/srv/index.html && echo in a >/srv/a/file
busybox-extras httpd -p 80 -h /srv
busybox-extras httpd -p 8080 -h /srv
echo '127.0.0.1 bench' >>/etc/hosts
log=/tmp/brig.log
# What curl prints: the status, and the version of HTTP.
fmt='%{http_code} h%{http_version}'

echo '== by default'
run() {
	want=$1 name=$2
	shift 2
	has "$want" "$name" brig run --log $log --log-format json "$@"
}
run '200 h2' 'https' curl -sS -o /dev/null -w "$fmt" https://example.com/
run '405' 'a POST: the server answers' curl -sS -o /dev/null -w "$fmt" -d x https://example.com/
run '200 h1.1' 'http' curl -sS -o /dev/null -w "$fmt" --http2 http://example.com/
run 'CN=brig sandbox' "the sandbox's CA" sh -c 'curl -sSv https://example.com/ 2>&1 | grep issuer:'
run '421' 'another host than the connection' curl -sS -o /dev/null -w "$fmt" -H 'Host: github.com' https://example.com/
run 'no response from bench' 'a service of the host' curl -sS http://bench/
run 'Read-only' 'the certificates' sh -c 'echo x >/etc/ssl/certs/ca-certificates.crt'
# shellcheck disable=SC2016
run 'file: mine' 'a variable set over the certificates' --env SSL_CERT_FILE=mine sh -c 'echo "file: $SSL_CERT_FILE"'
has '"msg":"tcp","sandbox"' 'log: a connection' grep '"decision":"https"' $log
has '"url":"https://example.com/"' 'log: a request' grep '"decision":"allow","reason":"default","status":200' $log
has 'is a local address' 'log: why there is no response' grep '"url":"http://bench/"' $log

echo '== rules'
rule() {
	want=$1 name=$2
	shift 2
	has "$want" "$name" brig run --allow-http 'GET http://bench:8080/a/*' "$@"
}
rule 'in a' 'allowed' curl -sS http://bench:8080/a/file
rule 'brig: GET http://bench:8080/ is not allowed' 'another path' curl -sS http://bench:8080/
rule 'brig: POST http://bench:8080/a/file is not allowed' 'another method' curl -sS -d x http://bench:8080/a/file
rule 'dot segments' 'a path out of the rule' curl -sS --path-as-is http://bench:8080/a/../index.html
rule 'connect to' 'another port isn'"'"'t local' curl -sS -m 10 http://bench:8081/
rule '200 h2' 'another host: the default' curl -sS -o /dev/null -w "$fmt" https://example.com/
has 'resolve host' 'default deny: another host' brig run --default deny --allow-http 'GET http://bench:8080' curl -sS https://example.com/
has '404 h2' 'https' brig run --default deny --allow-http 'GET https://*.com/a' curl -sS -o /dev/null -w "$fmt" https://example.com/a
has "O=" 'a TCP rule passes https as it is' brig run --allow-tcp example.com:443 sh -c 'curl -sSv https://example.com/ 2>&1 | grep issuer:'
refused 'dot segments' 'a bad rule' brig run --allow-http 'GET https://example.com/../a' true
finish
