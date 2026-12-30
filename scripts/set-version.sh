#!/usr/bin/env bash
# Sets the version of a release: the workspace version, the exact internal
# dependency pins, the Node package and its test, the version snippets in the
# docs and both lockfiles, then lists anything that still names the old version.
#
#   scripts/set-version.sh <new-version>
set -euo pipefail

cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }
fail() { echo "error: $*" >&2; exit 1; }

set_version() {
  local old new old_re file
  old="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
  new="$1"
  old_re="${old//./\\.}"
  [[ "$new" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "not a version: $new"
  [[ "$new" != "$old" ]] || fail "the version is already $new"
  step "Setting version $old -> $new"
  # sed -i.bak works with both BSD and GNU sed; only the backups made here are removed.
  edit() {
    local file="${*: -1}"
    sed -i.bak "$@"
    rm -f "$file.bak"
  }
  edit "/^\[workspace\.package\]/,/^\[/s/^version = \"$old_re\"/version = \"$new\"/" Cargo.toml
  # Exact pins in manifests, and the install snippets of the docs.
  while IFS= read -r file; do
    edit -e "s/\"=$old_re\"/\"=$new\"/g" -e "s/^\(curvy-[a-z]* = .*\)\"$old_re\"/\1\"$new\"/" \
      -e "s/--version $old_re /--version $new /g" "$file"
  done < <(git grep -l -F -e "\"=$old\"" -e "\"$old\"" -e "--version $old " -- '*Cargo.toml' '*.md' ':!CHANGELOG.md')
  edit "s/rsCoreVersion(), \"$old_re\"/rsCoreVersion(), \"$new\"/" bindings/node/test/binding.test.mjs
  (cd bindings/node && npm version "$new" --no-git-tag-version >/dev/null)
  cargo update --workspace --offline --quiet
  cargo update --workspace --offline --quiet --manifest-path fuzz/Cargo.toml
  step "Still naming $old (CHANGELOG.md and lockfiles excluded)"
  git grep -n -F "$old" -- ':!CHANGELOG.md' ':!*.lock' ':!*package-lock.json' || echo "nothing"
  echo
  echo "Next: add a '## [$new] - YYYY-MM-DD' entry to CHANGELOG.md and its link at the bottom."
}

[[ $# -eq 1 ]] || { echo "usage: scripts/set-version.sh <new-version>" >&2; exit 2; }
set_version "$1"
