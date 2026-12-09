#!/usr/bin/env bash
# Build every lab plugin to a .gem using the COSMOS image you already pulled.
# Run after COSMOS is up (the image openc3inc/openc3-operator:7.3.0 is local).
#   ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-1.0.0}"
IMG="openc3inc/openc3-operator:7.3.0"
for d in pwnsat-*/ ; do
  d="${d%/}"
  spec="$d/$d.gemspec"
  [ -f "$spec" ] || { echo "skip $d (no gemspec)"; continue; }
  echo "building $d ..."
  docker run --rm -v "$PWD/$d":/w -w /w "$IMG" sh -c "VERSION=$VERSION gem build $d.gemspec" >/dev/null
  ls "$d"/*.gem
done
echo "done."
