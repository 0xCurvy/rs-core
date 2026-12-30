# Security policy

## Reporting a vulnerability

Report it privately through GitHub: open the repository's
[Security tab](https://github.com/0xCurvy/rs-core/security) and choose
**Report a vulnerability**. Do not open a public issue or pull request.

Include the affected crate or package, its version or commit, and the steps or
input that show the problem. Use test keys only.

## Supported versions

Fixes are released for the latest version of the crates and npm packages.

## Scope

The crates `curvy-core`, `curvy-witness`, `curvy-prover` and `curvy-wasm`, the npm
packages `@0xcurvy/rs-core-wasm` and `@0xcurvy/rs-core-node`, the C ABI and the
build and release tooling of this repository.
[docs/threat-model.md](docs/threat-model.md) says what the library checks and what
the caller has to check.
