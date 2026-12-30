#!/usr/bin/env bash
# The release steps of .github/workflows/release.yml. RELEASING.md describes the
# release.
#
#   scripts/publish.sh check             the tag, the versions, CHANGELOG.md, and
#                                        that the commit is on main, or for a
#                                        prerelease on v4-develop, and passed CI
#   scripts/publish.sh crates            curvy-core and curvy-witness, then
#                                        curvy-prover and curvy-wasm, to crates.io
#   scripts/publish.sh wasm <directory>  the @0xcurvy/rs-core-wasm tarball there
#   scripts/publish.sh node <directory>  the @0xcurvy/rs-core-node tarballs there,
#                                        platform packages first
#
# Publishing runs only in a GitHub Actions job with `id-token: write`. Packages
# already published at this version are skipped, so a failed job can be rerun.
#
# --dry-run publishes nothing and runs anywhere: `check` skips the tag, the branch
# and CI, and reports the other failures as warnings; `crates` packages the crates;
# `wasm` and `node` ask npm for a dry run.
set -euo pipefail

cd "$(dirname "$0")/.."

# The job of ci.yml whose success shows that a run was not limited to documentation.
full_run_job="Rust quality and native build"

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

step() { printf '\n==> %s\n' "$*"; }
fail() { echo "error: $*" >&2; exit 1; }

command=""
directory=""
dry_run=0
for argument in "$@"; do
  case "$argument" in
    --dry-run) dry_run=1 ;;
    help | --help | -h) usage; exit 0 ;;
    *)
      if [[ -z "$command" ]]; then
        command="$argument"
      elif [[ -z "$directory" ]]; then
        directory="$argument"
      else
        usage >&2
        exit 2
      fi
      ;;
  esac
done
case "$command" in
  check | crates) [[ -z "$directory" ]] || { usage >&2; exit 2; } ;;
  wasm | node)
    [[ -d "$directory" ]] || { usage >&2; exit 2; }
    directory="$(cd "$directory" && pwd)"
    ;;
  *) usage >&2; exit 2 ;;
esac

if ((!dry_run)) && [[ "${GITHUB_ACTIONS:-}" != true ]]; then
  fail "releases are published by .github/workflows/release.yml; use --dry-run here"
fi

version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
[[ -n "$version" ]] || fail "no [workspace.package] version in Cargo.toml"
tag="v$version"
# npm refuses a prerelease without a dist-tag, and a prerelease must not become `latest`.
if [[ "${version%%+*}" == *-* ]]; then
  dist_tag=rc
  release_branches=(main v4-develop)
else
  dist_tag=latest
  release_branches=(main)
fi
branch_names="${release_branches[*]}"
branch_names="${branch_names// / or }"

# A failed release check stops a real run and warns in a dry run.
release_check() {
  if ((dry_run)); then
    echo "warning: $*" >&2
  else
    fail "$*"
  fi
}

check_versions() {
  step "Checking release $version"
  [[ -z "$(git status --porcelain)" ]] || release_check "the working tree is not clean"
  grep -q "^## \[${version//./\\.}\] - [0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}" CHANGELOG.md ||
    release_check "CHANGELOG.md has no dated '## [$version] - YYYY-MM-DD' entry"
  local node_version metadata crate crate_version
  node_version="$(node -p 'require("./bindings/node/package.json").version')"
  [[ "$node_version" == "$version" ]] || release_check "bindings/node/package.json is $node_version, not $version"
  metadata="$(cargo metadata --no-deps --format-version 1 --locked)"
  for crate in curvy-core curvy-witness curvy-prover curvy-wasm; do
    crate_version="$(node -e '
      const packages = JSON.parse(process.argv[1]).packages;
      console.log(packages.find((p) => p.name === process.argv[2])?.version ?? "");
    ' "$metadata" "$crate")"
    [[ "$crate_version" == "$version" ]] || release_check "$crate is $crate_version, not $version"
  done
}

# The tag v<version> is annotated, names this commit, and the commit is on a release branch.
check_tag() {
  step "Checking the tag $tag"
  [[ "${GITHUB_REF_NAME:-}" == "$tag" ]] || fail "the workflow ran for ${GITHUB_REF_NAME:-no tag}, not $tag"
  # A tag checkout stores a lightweight ref, so the tag object is fetched again.
  git fetch --quiet --force origin "+refs/tags/$tag:refs/tags/$tag"
  [[ "$(git cat-file -t "refs/tags/$tag")" == tag ]] || fail "$tag is not an annotated tag"
  [[ "$(git rev-parse "refs/tags/$tag^{commit}")" == "$(git rev-parse HEAD)" ]] || fail "$tag does not name HEAD"
  local branch
  for branch in "${release_branches[@]}"; do
    git fetch --quiet --force origin "+refs/heads/$branch:refs/remotes/origin/$branch"
    if git merge-base --is-ancestor HEAD "origin/$branch"; then
      echo "$tag is on $branch"
      return
    fi
  done
  fail "$(git rev-parse HEAD) is not on $branch_names"
}

# The ci.yml run of the push that put this commit on a release branch succeeded, and
# ran in full. A run that is still going is waited for. A commit can be on main while
# its run was on v4-develop, so the runs of every release branch count.
check_ci() {
  step "Checking CI"
  local head branches runs id attempt
  head="$(git rev-parse HEAD)"
  branches="$(printf '%s\n' "${release_branches[@]}" | jq -Rn '[inputs]')"
  for attempt in $(seq 1 150); do
    runs="$(gh run list --workflow ci.yml --commit "$head" --event push \
      --limit 20 --json databaseId,headBranch,headSha,status,conclusion |
      jq --arg sha "$head" --argjson branches "$branches" \
        '[.[] | select(.headSha == $sha and (.headBranch | IN($branches[])))]')"
    id="$(jq -r 'first(.[] | select(.status == "completed" and .conclusion == "success")) | .databaseId' \
      <<<"$runs")"
    if [[ -n "$id" ]]; then
      gh run view "$id" --json jobs |
        jq -e --arg name "$full_run_job" 'any(.jobs[]; .name == $name and .conclusion == "success")' >/dev/null ||
        fail "CI run $id skipped the build and test jobs; tag a commit whose push run ran them"
      echo "CI passed: run $id"
      return
    fi
    jq -e 'any(.[]; .status != "completed")' <<<"$runs" >/dev/null ||
      fail "no successful ci.yml push run on $branch_names for $head"
    echo "CI is still running (check $attempt); waiting"
    sleep 60
  done
  fail "timed out waiting for CI on $head"
}

publish_check() {
  check_versions
  if ((dry_run)); then
    echo "dry run: not checking the tag, the branch or CI"
    return
  fi
  check_tag
  check_ci
}

# crates.io sparse index entry; names of four or more characters live at aa/bb/name.
crate_published() {
  curl -fsS "https://index.crates.io/${1:0:2}/${1:2:2}/$1" 2>/dev/null |
    grep -qF "\"vers\":\"$version\""
}

publish_crates() {
  local crate dirty=() pending=() packages=()
  ((dry_run)) && dirty=(--allow-dirty)
  for crate in curvy-core curvy-witness curvy-prover curvy-wasm; do
    if crate_published "$crate"; then
      echo "$crate $version is already on crates.io; skipping"
      continue
    fi
    pending+=("$crate")
    packages+=(-p "$crate")
    step "Files in $crate"
    cargo package --locked "${dirty[@]+"${dirty[@]}"}" -p "$crate" --list
  done
  ((${#pending[@]})) || return 0
  # Packaging them together builds each crate from its packaged sources against
  # the others' packaged sources, so a crate that does not build stops the run
  # before anything is published.
  step "Packaging and building ${pending[*]}"
  cargo package --locked "${dirty[@]+"${dirty[@]}"}" "${packages[@]}"
  ((dry_run)) && return
  for crate in "${pending[@]}"; do
    step "Publishing $crate $version"
    cargo publish --locked -p "$crate"
    printf 'waiting for %s %s on the crates.io index' "$crate" "$version"
    until crate_published "$crate"; do
      printf '.'
      sleep 10
    done
    echo
  done
}

# Publishes one tarball, unless the registry already has that package version.
publish_tarball() {
  local package="$1" tarball="$2" options=(--provenance)
  [[ -f "$tarball" ]] || fail "no $tarball"
  if ((dry_run)); then
    options=(--dry-run)
  elif npm view "$package@$version" version >/dev/null 2>&1; then
    echo "$package@$version is already on npm; skipping"
    return
  fi
  step "Publishing $package@$version with dist-tag $dist_tag"
  echo "sha256 $(shasum -a 256 "$tarball" | cut -d' ' -f1)  ${tarball##*/}" |
    tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  npm publish "$tarball" --ignore-scripts --access public --tag "$dist_tag" "${options[@]}"
}

publish_wasm() {
  publish_tarball @0xcurvy/rs-core-wasm "$directory/0xcurvy-rs-core-wasm-$version.tgz"
}

publish_node() {
  local platform
  # Platform packages first, so the root package's optional dependencies resolve.
  for platform in darwin-arm64 linux-x64-gnu linux-arm64-gnu win32-x64-msvc; do
    publish_tarball "@0xcurvy/rs-core-node-$platform" "$directory/0xcurvy-rs-core-node-$platform-$version.tgz"
  done
  publish_tarball @0xcurvy/rs-core-node "$directory/0xcurvy-rs-core-node-$version.tgz"
}

"publish_$command"
