#!/bin/sh
# Checks a Unix socket of the host's (--socket), Docker's, with the rules of examples/docker.yaml: the sandbox runs containers of alpine only.
# It needs the host's Docker socket, and alpine:3 there: the rules let the sandbox pull nothing.
. /e2e/lib.sh

if [ "${1-}" = inside ]; then
	export DOCKER_HOST=tcp://docker.internal:80
	run() {
		want=$1 name=$2
		shift 2
		has "$want" "$name" docker run --rm --network none "$@"
	}
	has linux 'docker version' docker version --format '{{.Server.Os}}'
	run 'hello' 'docker run' alpine:3 echo hello
	run 'containers of alpine only' 'another image' busybox true
	run 'containers of alpine only' 'a mount' -v /:/host alpine:3 true
	run 'containers of alpine only' 'privileged' --privileged alpine:3 true
	run 'containers of alpine only' "the host's processes" --pid host alpine:3 true
	has 'containers of alpine only' "the host's network" docker run --rm --network host alpine:3 true
	has 'containers of alpine only' 'any network' docker run --rm alpine:3 true
	run 'containers of alpine only' 'a capability' --cap-add SYS_ADMIN alpine:3 true
	run 'containers of alpine only' 'no seccomp' --security-opt seccomp=unconfined alpine:3 true
	has 'not allowed: default' 'the list of containers' docker ps
	create() {
		has "$1" "$2" curl -sS -d "$3" http://docker.internal/containers/create
	}
	create 'twice, but for case' 'a key twice' '{"Image":"alpine:3","HostConfig":{"Privileged":false,"privileged":true}}'
	create 'containers of alpine only' 'a key in lower case' '{"Image":"alpine:3","HostConfig":{"privileged":true}}'
	has 'connect to' 'another port' curl -sS http://docker.internal:81/
	finish
fi

docker=docker.internal=/var/run/docker.sock
log=/tmp/brig.log
ok 'the checks in the sandbox' brig run --log $log --default deny --socket $docker --rules /examples/docker.yaml --mount /e2e:/e2e:ro /e2e/docker.sh inside
has 'no response from docker.internal' 'no rule that names it' brig run --log $log --socket $docker curl -sS http://docker.internal/version
has 'a socket is local' 'log: why' cat $log
refused 'must not reach' 'a mount that holds it' brig run --socket $docker --mount /var/run true
refused 'want NAME' 'a socket without a name' brig run --socket /var/run/docker.sock true
finish
