#!/bin/sh
# Checks profiles: brig run NAME, and brig profile.
. /e2e/lib.sh

P=/root/.config/brig/profiles
S=/root/.local/state/brig/echo
mkdir -p $P /etc/brig/profiles /srv/work && cd /srv/work || exit 1
cat >$P/echo.yaml <<'Y'
description: Says what it got, and where.
command: [sh, -c, 'echo "args: $*; dir: $(pwd); greeting: $GREETING"; ls /mnt', sh]
mount: ["${cwd}", "${state}/data:/mnt"]
dir: ${cwd}
env: GREETING=hello
log: ${state}/brig.log
net: none
Y
printf 'command: [echo, the host]\n' >/etc/brig/profiles/echo.yaml
printf 'description: The host has it.\ncommand: [echo, the host]\nnet: none\n' >/etc/brig/profiles/host.yaml

has 'args: -x --dir /tmp a b; dir: /srv/work; greeting: hello' "the flags after its name are its command's" brig run echo -x --dir /tmp a b
has 'greeting: bonjour' "the command line's flags win" brig run --env GREETING=bonjour echo
has 'other' 'NAME -- COMMAND' brig run echo -- sh -c 'echo other'
touch $S/data/kept
has 'kept' 'its state is mounted' brig run echo
has 'profile=echo' 'the log has it' cat $S/brig.log
has 'the host' "the host's" brig run host
has 'just echo' 'a program of its name' brig run --net none -- echo just echo
has "brig run '--dir=/srv/work'" 'show' brig profile show echo
has 'Says what it got, and where.' 'list' brig profile list
has 'The host has it.' "list: the host's" brig profile list

mkdir -p .config/brig/profiles
printf 'command: [echo, the folder]\n' >.config/brig/profiles/local.yaml
refused 'local' 'none from the working directory' brig run --net none local
refused 'must not reach' 'a mount that holds the profiles' brig run --mount /root/.config true
printf 'command: [true]\nnone: x\n' >$P/bad.yaml
rm -rf /tmp/state && mkdir -p /tmp/state/brig
refused 'must not reach' 'where the states will be' env XDG_STATE_HOME=/tmp/state brig run --net none --mount /tmp/state/brig true
mkdir -p /root/.local/state/brig/other/home
refused 'must not reach' "another profile's state" brig run --mount /root/.local/state/brig/other/home echo
refused 'none' 'a flag that brig run has not' brig run bad

SRC=/tmp/src
mkdir -p $SRC/profiles $SRC/images/tool
printf 'command: [tool]\nimage: tool\nnet: none\n' >$SRC/profiles/tool.yaml
printf 'FROM scratch\nCOPY tool /bin/\n' >$SRC/images/tool/Dockerfile
echo a tool >$SRC/images/tool/tool
has 'images/tool: installed' 'install' brig install --source $SRC tool
has 'a tool' "its image's recipe" cat /root/.config/brig/images/tool/tool
has 'images/tool: unchanged' 'install again' brig install --source $SRC tool
echo mine >>/root/.config/brig/images/tool/tool
refused '--force' 'install over a change' brig install --source $SRC tool
ok 'install --force' brig install --source $SRC --force tool
has '--image=tool' 'show it' brig profile show tool
finish
