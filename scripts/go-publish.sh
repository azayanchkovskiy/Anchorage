#!/usr/bin/env bash
# go-publish.sh — build a Go module zip and upload it to an Anchorage Go proxy.
#
# Usage:
#   ANCHORAGE_USER='robot$proj+ci' ANCHORAGE_TOKEN=secret \
#     scripts/go-publish.sh <repo-url> <version> [module-dir]
#
#   repo-url    e.g. https://registry.example.com/repository/go/myproject
#   version     semver tag, e.g. v1.2.3 (major >= 2 needs a /vN module path)
#   module-dir  directory with go.mod (default: current directory)
#
# The module path is read from go.mod. Files are packed under
# "<module>@<version>/" as the GOPROXY protocol requires; .git, nested modules
# (subdirectories with their own go.mod) and vendor/ are excluded.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  sed -n '2,15p' "$0" >&2
  exit 2
fi
repo="${1%/}"
version="$2"
dir="${3:-.}"

command -v zip >/dev/null || { echo "zip is required" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
[[ -f "$dir/go.mod" ]] || { echo "$dir/go.mod not found" >&2; exit 1; }
[[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+incompatible)?$ ]] ||
  { echo "invalid version '$version' (want vX.Y.Z[-pre])" >&2; exit 1; }

module="$(awk '$1 == "module" { gsub(/["`]/, "", $2); print $2; exit }' "$dir/go.mod")"
[[ -n "$module" ]] || { echo "no module directive in $dir/go.mod" >&2; exit 1; }

# Case-encode per GOPROXY protocol: uppercase letter -> "!" + lowercase.
escape() {
  local s="$1" out="" c i
  for ((i = 0; i < ${#s}; i++)); do
    c="${s:i:1}"
    if [[ "$c" =~ [A-Z] ]]; then
      out+="!$(printf '%s' "$c" | tr '[:upper:]' '[:lower:]')"
    else
      out+="$c"
    fi
  done
  printf '%s' "$out"
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
root="$tmp/$module@$version"
mkdir -p "$root"

absdir="$(cd "$dir" && pwd)"
# Directories of nested modules (excluded from this module's zip).
nested=()
while IFS= read -r m; do
  d="$(dirname "$m")"
  [[ "$d" == "." ]] || nested+=("${d#./}")
done < <(cd "$absdir" && find . -name go.mod -not -path './.git/*')

(
  cd "$absdir"
  find . -type f \
    -not -path './.git/*' -not -path './.hg/*' -not -path './.svn/*' -not -path './vendor/*' -print
) | while IFS= read -r f; do
  rel="${f#./}"
  skip=0
  for n in "${nested[@]+"${nested[@]}"}"; do
    [[ "$rel" == "$n/"* ]] && { skip=1; break; }
  done
  [[ $skip -eq 1 ]] && continue
  mkdir -p "$root/$(dirname "$rel")"
  cp -p "$absdir/$rel" "$root/$rel"
done

zipfile="$tmp/module.zip"
(cd "$tmp" && zip -q -r -D -X "$zipfile" "$module@$version")

url="$repo/$(escape "$module")/@v/$(escape "$version").zip"
echo "Uploading $module@$version -> $url" >&2
auth=()
if [[ -n "${ANCHORAGE_USER:-}" ]]; then
  auth=(-u "${ANCHORAGE_USER}:${ANCHORAGE_TOKEN:-}")
fi
curl -fsS "${auth[@]+"${auth[@]}"}" -X PUT -H 'Content-Type: application/zip' --data-binary "@$zipfile" "$url"
echo
