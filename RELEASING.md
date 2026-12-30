# Releasing

Every crate and package shares one version. Pushing the tag `v<version>` runs
[`.github/workflows/release.yml`](.github/workflows/release.yml), which publishes:

| Registry | Packages |
|---|---|
| crates.io | `curvy-core`, `curvy-witness`, `curvy-prover`, `curvy-wasm` |
| npm | `@0xcurvy/rs-core-wasm` |
| npm | `@0xcurvy/rs-core-node` and its `darwin-arm64`, `linux-x64-gnu`, `linux-arm64-gnu` and `win32-x64-msvc` packages |

Nothing is published from a developer's computer.

## 1. Prepare the release commit

1. Set the version everywhere:

   ```bash
   scripts/set-version.sh 0.2.0
   ```

   It updates `Cargo.toml`, the exact internal pins, `bindings/node` (package,
   lockfile and test), the version snippets in the docs and both lockfiles, then
   lists anything that still names the old version.
2. Add the dated `## [0.2.0] - YYYY-MM-DD` entry to `CHANGELOG.md` and its compare
   link at the bottom.
3. Check that the last run of
   [the leakage assessment](.github/workflows/leakage.yml) on this code passed,
   or start one (`gh workflow run leakage.yml --ref <branch>`).
4. Merge to `main` and wait for CI to pass. A prerelease can be on `v4-develop`
   instead. The release refuses a commit whose push run skipped the build and test
   jobs, as a documentation-only commit's does: the commit to tag must change more
   than documentation.

## 2. Tag

On the merged commit:

```bash
scripts/publish.sh check --dry-run          # prints a warning for each problem
git tag -a v0.2.0 -m "rs-core 0.2.0"
git push origin v0.2.0
```

A pushed `v*` tag cannot be moved or deleted. When the tagged commit is refused,
release the next version.

A prerelease works the same way, with a version such as `0.2.0-rc.1`.

## 3. What the workflow does

1. Refuses the tag unless it is annotated, names a commit on `main` (a prerelease:
   on `main` or `v4-develop`) whose `ci.yml` push run passed, matches every package
   version and has its `CHANGELOG.md` entry.
2. Builds the browser modules and proves with them in Chromium, Firefox and
   WebKit; packs the WASM package, installs it and proves with it.
3. Builds the four Node binaries, assembles the npm packages, and runs the Node
   suite on the packaged files on macOS arm64, Linux x64, Linux arm64 and Windows
   x64.
4. Publishes those tarballs to npm with provenance, and the crates to crates.io.

A prerelease goes to the npm `rc` tag (`npm install @0xcurvy/rs-core-wasm@rc`), a
release to `latest`.

## After a failure

Use **Re-run failed jobs**. It keeps the files the successful jobs built, and
publishing skips every package version the registry already holds. A published
version cannot be replaced: if a package needs a code change, release a new
version.

## Trying the steps locally

These publish nothing:

```bash
scripts/publish.sh check --dry-run
scripts/publish.sh crates --dry-run
scripts/build.sh npm --pack                 # the WASM package
scripts/publish.sh wasm . --dry-run
scripts/build.sh node-release               # Apple Silicon Mac with Docker Buildx
scripts/publish.sh node bindings/node/release/tarballs --dry-run
```

## One-time setup

For an owner of the repository, the npm packages and the crates.

**GitHub** (repository settings):

- Create the environment `release`. Restrict its deployment tags to `v*` and, if
  releases need a second person, add required reviewers.
- On `main` and `v4-develop`, require a pull request and the status check
  `CI passed`.
- Add a tag ruleset for `v*` that limits who can create, move or delete tags.
- Turn on Dependabot alerts and security updates, secret scanning with push
  protection, and private vulnerability reporting.

**npm**: for each of `@0xcurvy/rs-core-wasm`, `@0xcurvy/rs-core-node`,
`@0xcurvy/rs-core-node-darwin-arm64`, `@0xcurvy/rs-core-node-linux-x64-gnu`,
`@0xcurvy/rs-core-node-linux-arm64-gnu` and `@0xcurvy/rs-core-node-win32-x64-msvc`,
add a trusted publisher (package settings): GitHub Actions, organization
`0xCurvy`, repository `rs-core`, workflow `release.yml`, environment `release`. Under
allowed actions, allow `npm publish`: by default a publisher may only stage packages. npm
drops a new trusted publisher that publishes nothing within two days, so add them just
before the release. Then set publishing access to require two-factor authentication and disallow
tokens, and revoke existing publish tokens.

**crates.io**: for each of `curvy-core`, `curvy-witness`, `curvy-prover` and
`curvy-wasm`, add a trusted publisher (crate settings): repository
`0xCurvy/rs-core`, workflow `release.yml`, environment `release`. Then revoke
existing publish tokens.

A package that was never published cannot have a trusted publisher: publish its
first version by hand, then add one.
