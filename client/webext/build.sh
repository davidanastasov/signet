#!/bin/sh
# Build the unpacked extensions into build/webext/{chromium,firefox}.
set -eu
here=$(dirname "$0")
for b in chromium firefox; do
	out=$here/../build/webext/$b
	rm -rf "$out"; mkdir -p "$out"
	cp "$here/page.js" "$here/bridge.js" "$here/background.js" "$here/chooser.html" "$here/chooser.css" "$here/chooser.js" "$out/"
	cp "$here/manifest.$b.json" "$out/manifest.json"
done
