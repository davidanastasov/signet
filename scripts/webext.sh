#!/bin/sh
# Build the unpacked extensions into build/webext/{chromium,firefox}.
set -eu
cd "$(dirname "$0")/.."
for b in chromium firefox; do
	out=build/webext/$b
	rm -rf "$out"; mkdir -p "$out"
	cp webext/page.js webext/bridge.js webext/background.js "$out/"
	cp "webext/manifest.$b.json" "$out/manifest.json"
done
