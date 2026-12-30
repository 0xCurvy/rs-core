# Contributing

Report vulnerabilities as [SECURITY.md](SECURITY.md) says, not in an issue.

## Setup

`rust-toolchain.toml` pins the compiler. The other tools each build and check
needs are listed by `scripts/build.sh help` and `scripts/check.sh help`.

## Before a pull request

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
scripts/check.sh all
```

`scripts/check.sh all` says which checks it skipped for want of a build or tool.
The pull request needs the `CI passed` check.

## Rules

- A behaviour fix comes with a test that fails without it.
- Wire formats, snapshot formats and cryptographic constructions do not change in
  place: a different scheme gets a new version, label or salt.
- BN254 results stay byte for byte the same.
- A change that callers see gets a line under "Unreleased" in `CHANGELOG.md`.
- Comments say what the code does and the limits a maintainer has to keep.
- A new dependency passes `cargo deny check`, and lockfiles are committed.
- GitHub Actions are pinned by commit.

[docs/architecture.md](docs/architecture.md) describes the layout.
[RELEASING.md](RELEASING.md) describes releases.
