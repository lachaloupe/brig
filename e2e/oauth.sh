#!/bin/sh
# Checks that brig keeps the tokens of an OAuth endpoint (--oauth) out of the sandbox, and for the next one (--vault).
. /e2e/lib.sh

auth=http://auth:8081/cgi-bin/token
if [ "${1-}" = login ]; then
	curl -sS -d code=1 $auth >/work/tokens
	has 'access-brig' "a stand-in of the access token" cat /work/tokens
	ok 'no token' sh -c '! grep s3cret /work/tokens'
	finish
fi
if [ "${1-}" = inside ]; then
	# shellcheck disable=SC2046
	set -- $(tr -d '{}"' </work/tokens | tr ',' ' ')
	access=${1#access_token:} refresh=${2#refresh_token:}
	has 'got Bearer access-s3cret-1' 'the token, to its host' curl -sS -H "Authorization: Bearer $access" http://auth:8081/cgi-bin/api
	has 'got Bearer access-brig' 'the stand-in, to another' curl -sS -H "Authorization: Bearer $access" http://other:8081/cgi-bin/api
	has "$access" 'a refresh' curl -sS -d "refresh_token=$refresh" $auth
	has 'got Bearer access-s3cret-2' 'the new token' curl -sS -H "Authorization: Bearer $access" http://auth:8081/cgi-bin/api
	has 'no response from auth:8081' 'another spelling of the endpoint' curl -sS -d code=1 $auth/
	finish
fi

# An endpoint whose tokens are for the refresh they come from, and an API that repeats the token it gets.
mkdir -p /srv/cgi-bin /work
cat >/srv/cgi-bin/token <<'C'
#!/bin/sh
n=1
read -r body
case "$body" in *refresh-s3cret-1*) n=2 ;; esac
printf 'Content-Type: application/json\r\n\r\n{"access_token":"access-s3cret-%s","refresh_token":"refresh-s3cret-%s"}' $n $n
C
cat >/srv/cgi-bin/api <<'C'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\ngot %s\n' "$HTTP_AUTHORIZATION"
C
chmod +x /srv/cgi-bin/*
busybox-extras httpd -p 8081 -h /srv
echo '127.0.0.1 auth other' >>/etc/hosts
log=/tmp/brig.log

run() {
	brig run --log $log --allow-http '* http://auth:8081' --allow-http '* http://other:8081' --oauth "$auth" --vault /root/state/vault.json \
		--mount /e2e:/e2e:ro --mount /work "$@"
}
run /e2e/oauth.sh login || fails=1
run /e2e/oauth.sh inside || fails=1
has 'another spelling of the token endpoint' 'log: why' cat $log
ok 'log: no token' sh -c "! grep s3cret $log"
has '-rw-------' "the vault is its owner's" ls -l /root/state/vault.json
has 'curl:' 'a connection that would pass' brig run --log $log --allow-tcp auth:8081 --oauth "$auth" curl -sS -d code=1 $auth
has 'have brig inspect' 'log: why' cat $log
mkdir /tmp/state
refused 'must not reach' 'a mount that holds the vault' brig run --oauth "$auth" --vault /tmp/state/vault.json --mount /tmp/state true
refused 'want http or https' 'a bad endpoint' brig run --oauth auth true
refused 'for the tokens of --oauth' 'a vault for nothing' brig run --vault /tmp/state/vault.json true
finish
