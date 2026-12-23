#!/usr/bin/env bash
# Writes a release version into every file that states it.
set -euo pipefail

version=${1:?usage: scripts/set-version.sh X.Y.Z}
version=${version#v}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || {
  echo "not a version: $version" >&2
  exit 1
}
cd "$(dirname "$0")/.."

sed -i -E "s|^(  \"version\": \")[^\"]*|\1$version|" package.json
sed -i -E "s|(HaoZeke/large-file-auditor@)[^[:space:]]+|\1v$version|" README.md

# A pattern that no longer matches must not pass as a finished bump.
grep -qF "\"version\": \"$version\"" package.json
grep -qF "HaoZeke/large-file-auditor@v$version" README.md
