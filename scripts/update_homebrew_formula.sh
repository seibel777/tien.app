#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <tag> <checksums.txt> [formula_path]"
  echo "Example: $0 v0.1.0 dist/checksums.txt Formula/tien.rb"
  exit 1
fi

tag="$1"
checksums="$2"
formula_path="${3:-Formula/tien.rb}"
version="${tag#v}"

if [ ! -f "$checksums" ]; then
  echo "checksums file not found: $checksums"
  exit 1
fi
if [ ! -f "$formula_path" ]; then
  echo "formula not found: $formula_path"
  exit 1
fi

get_sha() {
  local name="$1"
  awk -v target="$name" '$2==target{print $1; found=1; exit} END{if(!found) exit 1}' "$checksums"
}

sha_darwin_arm64=$(get_sha "tien_darwin_arm64")
sha_darwin_amd64=$(get_sha "tien_darwin_amd64")
sha_linux_arm64=$(get_sha "tien_linux_arm64")
sha_linux_amd64=$(get_sha "tien_linux_amd64")

perl -pi -e "s/__TAG__/${tag}/g" "$formula_path"
perl -pi -e "s/__VERSION__/${version}/g" "$formula_path"
perl -pi -e "s/__SHA_DARWIN_ARM64__/${sha_darwin_arm64}/g" "$formula_path"
perl -pi -e "s/__SHA_DARWIN_AMD64__/${sha_darwin_amd64}/g" "$formula_path"
perl -pi -e "s/__SHA_LINUX_ARM64__/${sha_linux_arm64}/g" "$formula_path"
perl -pi -e "s/__SHA_LINUX_AMD64__/${sha_linux_amd64}/g" "$formula_path"

echo "Updated $formula_path for ${tag}"
