#!/bin/sh
# Checks brig's command line.
. /e2e/lib.sh

has devel 'version' brig version
has 'Runs coding agents' 'help' brig --help
refused nonsense 'an unknown command' brig nonsense
finish
