#!/usr/bin/env bash
# Compile against the official SDK without changing the library's module.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp go.mod "$work/live.mod"
cp go.sum "$work/live.sum"
go get -modfile="$work/live.mod" github.com/openbao/openbao/api/v2@v2.7.1
go test -race -modfile="$work/live.mod" -c -o "$work/live" ./openbao/testdata
# The test only talks to its own in-memory child. Never inherit SDK settings,
# proxy configuration, host credentials or the user's OpenBao token helper.
env -i PATH="$PATH" HOME="$work" "$work/live" -test.v -test.timeout=90s
