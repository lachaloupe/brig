#!/bin/sh
# Checks the headers brig sets, and the plugins it runs.
. /e2e/lib.sh

if [ "${1-}" = inside ]; then
	url=http://bench:8081/cgi-bin/auth
	has 'got Bearer s3cret' "brig's header, not the sandbox's" curl -sS -H 'Authorization: placeholder' $url
	has 'got placeholder' "a header for HTTPS only" curl -sS -H 'Authorization: placeholder' http://other:8081/cgi-bin/auth
	has 'TRACE is not allowed' 'TRACE' curl -sS -X TRACE $url
	ok "the sandbox hasn't it" sh -c '! env | grep s3cret'
	finish
fi

# A service that answers with the credentials it got.
mkdir -p /srv/cgi-bin
cat >/srv/cgi-bin/auth <<'C'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'
echo "got $HTTP_AUTHORIZATION"
C
chmod +x /srv/cgi-bin/auth
busybox-extras httpd -p 8081 -h /srv
echo '127.0.0.1 bench other' >>/etc/hosts
export TOKEN=s3cret
log=/tmp/brig.log

# shellcheck disable=SC2016
ok 'the checks in the sandbox' brig run --log $log --allow-http 'GET http://bench:8081' --allow-http 'GET http://other:8081' \
	--header 'http://bench Authorization: Bearer $TOKEN' --header 'other Authorization: Bearer $TOKEN' \
	--mount /e2e:/e2e:ro /e2e/plugins.sh inside
has 'signer=headers' 'log: who signed' cat $log
ok "log: no credential" sh -c "! grep s3cret $log"
# shellcheck disable=SC2016
refused 'no variable NOPE' 'no such variable' brig run --header 'bench X-Key: ${NOPE}' true
refused 'its SHA-256 is' 'another digest' brig run --plugin /usr/local/bin/once@sha256:0000 true
refused 'the plugin ended' 'no plugin' brig run --plugin /bin/busybox true
refused 'must not reach' 'a mount that holds a plugin' brig run --plugin /usr/local/bin/once --mount /usr/local/bin true
finish
