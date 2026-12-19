#!/bin/sh
set -eu
# Use the actual built core, an ephemeral identity, no persistent app state,
# a distinct process ID namespace, and a conditional UI test entry point.
mkdir -p .build/qa
work=$(mktemp -d "$PWD/.build/qa/run.XXXXXX")
trap 'case "$work" in "$PWD"/.build/qa/run.??????) /bin/rm -rf "$work";; esac' EXIT
app="$work/Lanvia.app"
/usr/bin/ditto dist/Lanvia.app "$app"
plutil -replace CFBundleIdentifier -string local.lanvia.qa "$app/Contents/Info.plist"
xcrun swiftc -parse-as-library -O -D LANVIA_QA -swift-version 5 -target arm64-apple-macosx15.0 -module-cache-path .build/clang mac/*.swift tests/Native*.swift tests/Measurements.swift -o "$app/Contents/MacOS/Lanvia"
codesign --force --timestamp=none --sign - "$app"
codesign --verify --strict --deep "$app"
if [ "${1:-}" = "--offline-routes" ]; then
    "$app/Contents/MacOS/Lanvia" --offline-routes
    exit
fi
if [ "${1:-}" = "--offline-auth" ]; then
    go run -mod=readonly -buildvcs=false ./tests/native "$app/Contents/MacOS/Lanvia" --offline-auth
    exit
fi
go run -mod=readonly -buildvcs=false ./tests/native "$app/Contents/MacOS/Lanvia"
