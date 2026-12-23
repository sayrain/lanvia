#!/bin/sh
set -eu
exec python3 -B tests/app_fixture.py "$@"
