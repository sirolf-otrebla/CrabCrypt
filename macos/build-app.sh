#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p target
target=$(cd target && pwd -P)
destination="$target/release"
export MACOSX_DEPLOYMENT_TARGET
MACOSX_DEPLOYMENT_TARGET=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' macos/Info.plist)
app="$destination/CrabCrypt.app"
mkdir -p "$destination"
stage=$(mktemp -d "$destination/.CrabCrypt-build.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
bundle="$stage/CrabCrypt.app"
bin="$bundle/Contents/MacOS"
mkdir -p "$bin"
cp macos/Info.plist "$bundle/Contents/Info.plist"
cp -R macos/Resources "$bundle/Contents/Resources"
cp macos/*.swift "$stage/"

cargo build --locked --release --target-dir "$target" --bin crabcrypt
cp "$target/release/crabcrypt" "$bin/crabcrypt"
xcrun swiftc -O -swift-version 6 -warnings-as-errors -parse-as-library \
    -target "$(uname -m)-apple-macos$MACOSX_DEPLOYMENT_TARGET" -module-cache-path "$target/swift-module-cache" \
    "$stage"/*.swift -o "$bin/CrabCryptUI"
codesign --force --sign - "$bin/crabcrypt"
codesign --force --sign - "$bundle"
codesign --verify --deep --strict "$bundle"

# Publish the verified worker and UI together, even when replacing a running build.
xcrun swift -module-cache-path "$target/swift-module-cache" - "$bundle" "$app" <<'SWIFT'
import Darwin
import Foundation

let source = CommandLine.arguments[1]
let target = CommandLine.arguments[2]
if renamex_np(source, target, UInt32(RENAME_EXCL)) != 0 {
    guard errno == EEXIST, renamex_np(source, target, UInt32(RENAME_SWAP)) == 0 else {
        perror("Publishing CrabCrypt.app")
        exit(1)
    }
}
SWIFT
printf '%s\n' "$app"
