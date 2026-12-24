#!/bin/sh
# Checks brig-aws against AWS's STS, which knows none of the credentials here, and says so of a signed request only.
# It needs the internet (sts.amazonaws.com).
. /e2e/lib.sh

if [ "${1-}" = inside ]; then
	has 'BRIGPLACEHOLDER' 'the placeholder' printenv AWS_SECRET_ACCESS_KEY
	cat >/tmp/sts <<-C
		url = https://sts.amazonaws.com/
		aws-sigv4 = aws:amz:us-east-1:sts
		user = $AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY
		data = Version=2011-06-15
	C
	has InvalidClientTokenId 'a signed request' curl -sSK /tmp/sts -d Action=GetCallerIdentity
	has 'who am I: only' 'another action' curl -sSK /tmp/sts -d Action=GetSessionToken
	has 'more than one way' 'an action that says it is another' curl -sSK /tmp/sts -d Action=GetSessionToken -H 'X-Amz-Target: A.GetCallerIdentity'
	finish
fi

export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY AWS_REGION=us-east-1
aws=$(command -v brig-aws)
cat >/tmp/rules.yaml <<'Y'
rules:
  - name: STS
    when: op.kind in ["dns", "tcp"] && op.host == "sts.amazonaws.com" && op.port in [0, 443]
  - name: "who am I: only"
    when: op.kind == "http" && op.host == "sts.amazonaws.com"
    allow: op.api.signer == "aws" && op.api.action == "GetCallerIdentity"
Y
log=/tmp/brig.log
ok 'the checks in the sandbox' brig run --log $log --default deny --rules /tmp/rules.yaml \
	--plugin "$aws@sha256:$(sha256sum "$aws" | cut -d' ' -f1)" --mount /e2e:/e2e:ro /e2e/aws.sh inside
has 'plugin=aws service=sts action=GetCallerIdentity' 'log: the action' cat $log
has 'signer=aws' 'log: who signed' cat $log
ok 'log: no credential' sh -c "! grep wJalr $log"
unset AWS_SECRET_ACCESS_KEY
refused 'the plugin ended' 'no credentials' brig run --plugin "$aws" true
finish
