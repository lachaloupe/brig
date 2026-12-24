#!/bin/sh
# Checks the profiles claude and claude-key, with e2e/fake in place of Anthropic's token endpoint and API.
. /e2e/lib.sh

export BRIG_SOURCE=/brig
S=/root/.local/state/brig
mkdir -p /work && cd /work || exit 1

# The first run installs the profile, and builds its image.
if ! timeout 280 brig run claude --version >/tmp/first 2>&1 </dev/null; then
	echo "FAIL  the first run: $(tail -20 /tmp/first)"
	exit 1
fi
has 'installing it from /brig' 'the first run installs the profile' cat /tmp/first
has '(Claude Code)' 'and runs it' cat /tmp/first
export BRIG_SOURCE=/nowhere
refused 'no profile claude-key in /nowhere' 'a source without the profile' brig run claude-key --version
refused 'executable' 'no install of a program' brig run --net none -- claude-key
ok 'install claude-key' brig install --source /brig claude-key

fake &
until_ok test -e /tmp/fake.log
export SSL_CERT_FILE=/tmp/fake.pem
echo '127.0.0.1 platform.claude.com api.anthropic.com other' >>/etc/hosts
cat >/usr/local/bin/run <<'F'
#!/bin/sh
exec brig run --default deny --allow-http '* https://platform.claude.com/**' --allow-http '* https://api.anthropic.com/**' "$@"
F
cat >/work/secrets <<'F'
#!/bin/sh
if { env; cat /proc/*/environ; grep -r . /root /work --exclude=secrets; } 2>/dev/null | grep -qa s3cret; then echo a secret; else echo no secret; fi
F
chmod +x /usr/local/bin/run /work/secrets

export ANTHROPIC_API_KEY=sk-ant-api03-s3cret-key
has 'hello from the fake API' 'with a key' run claude-key -p hi
has "key=$ANTHROPIC_API_KEY" 'the API gets the key' grep v1/messages /tmp/fake.log
has 'ANTHROPIC_API_KEY=placeholder' 'the sandbox has a placeholder' run claude-key -- env
has 'no secret' 'and no key' run claude-key -- ./secrets
ok 'it works in the current directory' run claude-key -- sh -c 'pwd >where'
has '/work' "the host's" cat /work/where
unset ANTHROPIC_API_KEY

latest() { grep -o 's3cret-access-[0-9]*' $S/claude/vault.json | cut -d- -f3; }
has 'Login successful' 'login' run --env CLAUDE_CODE_OAUTH_REFRESH_TOKEN=sk-ant-ort01-initial --env 'CLAUDE_CODE_OAUTH_SCOPES=user:inference user:profile' claude auth login
has '"accessToken":"sk-ant-oat01-' 'the sandbox has stand-ins' cat $S/claude/home/.claude/.credentials.json
has 'no secret' 'and no token' run claude -- ./secrets
has 's3cret-refresh-' 'the vault has the tokens' cat $S/claude/vault.json
before=$(latest)
has 'hello from the fake API' 'logged in, in another sandbox' run claude -p hi
after=$(latest)
ok 'which refreshed the tokens' test "$after" -gt "$before"
has "auth=Bearer sk-ant-oat01-s3cret-access-$after-" 'the API gets the latest' sh -c 'grep v1/messages /tmp/fake.log | tail -1'
ok 'log: no token' sh -c "! grep s3cret $S/claude/brig.log"
finish
