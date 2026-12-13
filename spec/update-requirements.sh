#!/usr/bin/env bash
# Regenerates spec/requirements/<name>.ttl from the published specs.
#
# Usage: spec/update-requirements.sh [bolid-spec binary]
# Run from the repository root. Commit the result: a diff means a spec changed.
set -euo pipefail

bin=${1:-target/debug/bolid-spec}
root=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failed=0
while read -r name url; do
  [[ -z $name || $name == \#* ]] && continue
  if ! curl -sSfL --retry 3 -H 'Accept: text/html' "$url" -o "$tmp/$name.html"; then
    echo "::warning::cannot fetch $name ($url)"
    failed=$((failed + 1))
    continue
  fi
  if ! "$bin" extract --input "$tmp/$name.html" --base "$url" --output "$root/requirements/$name.ttl"; then
    echo "::warning::cannot extract requirements from $name ($url)"
    failed=$((failed + 1))
  fi
done < "$root/specs.txt"

# A spec that is down or malformed must not block the build; the warnings and
# the snapshot diff surface it.
echo "$failed spec(s) could not be processed"
