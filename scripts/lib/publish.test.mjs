import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const version = readFileSync(join(root, "Cargo.toml"), "utf8").match(
  /\[workspace\.package\][\s\S]*?\nversion = "([^"]+)"/,
)[1];
const skip = process.platform === "win32" || spawnSync("jq", ["--version"]).status !== 0;

function publish(args, { environment = {}, tools = {}, source = root } = {}) {
  const directory = mkdtempSync(join(tmpdir(), "curvy publish "));
  try {
    for (const [name, body] of Object.entries(tools)) {
      writeFileSync(join(directory, name), `#!/bin/sh\n${body}\n`);
      chmodSync(join(directory, name), 0o755);
    }
    const env = { ...process.env, ...environment, PATH: `${directory}${delimiter}${process.env.PATH}` };
    if (!("GITHUB_ACTIONS" in environment)) delete env.GITHUB_ACTIONS;
    delete env.GITHUB_STEP_SUMMARY;
    return spawnSync(join(source, "scripts/publish.sh"), args, { env, encoding: "utf8" });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("publishing is refused outside GitHub Actions", { skip }, () => {
  // Stand-ins, so that a regression cannot reach a registry.
  const tools = { cargo: "exit 1", npm: "exit 1", curl: "exit 1" };
  for (const args of [["crates"], ["wasm", tmpdir()], ["node", tmpdir()]]) {
    const run = publish(args, { tools });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /release\.yml/);
  }
});

// Calls `use` with a directory that has the release script and the files it reads, at `release`.
function withRelease(release, use) {
  const source = mkdtempSync(join(tmpdir(), "curvy release "));
  try {
    mkdirSync(join(source, "scripts"));
    mkdirSync(join(source, "bindings/node"), { recursive: true });
    copyFileSync(join(root, "scripts/publish.sh"), join(source, "scripts/publish.sh"));
    writeFileSync(join(source, "Cargo.toml"), `[workspace.package]\nversion = "${release}"\n`);
    writeFileSync(join(source, "CHANGELOG.md"), `## [${release}] - 2026-01-01\n`);
    writeFileSync(join(source, "bindings/node/package.json"), JSON.stringify({ version: release }));
    return use(source);
  } finally {
    rmSync(source, { recursive: true, force: true });
  }
}

// `check` as the release workflow runs it, for a commit that the branches `on` contain
// and whose CI run was a push to `ranOn`. `release` replaces the version of this repository.
function check({ on = ["main"], ranOn = "main", rustJob = "success", release }) {
  const git = `case "$1" in
  status | fetch) ;;
  cat-file) echo tag ;;
  rev-parse) echo 1111111 ;;
  merge-base) case " ${on.map((branch) => `origin/${branch}`).join(" ")} " in *" $4 "*) ;; *) exit 1 ;; esac ;;
esac`;
  const gh = `case "$2" in
  list) echo '[{"databaseId":7,"headBranch":"${ranOn}","headSha":"1111111","status":"completed","conclusion":"success"}]' ;;
  view) echo '{"jobs":[{"name":"Rust quality and native build","conclusion":"${rustJob}"}]}' ;;
esac`;
  const environment = { GITHUB_ACTIONS: "true", GITHUB_REF_NAME: `v${release ?? version}` };
  if (!release) return publish(["check"], { environment, tools: { git, gh } });
  const packages = ["core", "witness", "prover", "wasm"].map((name) => ({ name: `curvy-${name}`, version: release }));
  const cargo = `echo '${JSON.stringify({ packages })}'`;
  return withRelease(release, (source) => publish(["check"], { environment, tools: { git, gh, cargo }, source }));
}

test("check passes a tagged commit on main whose CI ran in full", { skip }, () => {
  const run = check({});
  assert.equal(run.status, 0, run.stderr);
});

test("check refuses a commit that is not on main", { skip }, () => {
  const run = check({ on: [] });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /not on main/);
});

test("check passes a prerelease on v4-develop, also once main contains it", { skip }, () => {
  for (const on of [["v4-develop"], ["main", "v4-develop"]]) {
    const run = check({ release: "1.0.0-rc.1", on, ranOn: "v4-develop" });
    assert.equal(run.status, 0, run.stderr);
  }
});

test("check refuses a release that is only on v4-develop", { skip }, () => {
  const run = check({ release: "1.0.0", on: ["v4-develop"], ranOn: "v4-develop" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /not on main$/m);
});

test("check refuses a release whose CI ran on another branch only", { skip }, () => {
  for (const [release, ranOn] of [["1.0.0", "v4-develop"], ["1.0.0-rc.1", "feature"]]) {
    const run = check({ release, ranOn });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /no successful ci\.yml push run/);
  }
});

test("check refuses a prerelease that is on no release branch", { skip }, () => {
  const run = check({ release: "1.0.0-rc.1", on: ["feature"], ranOn: "feature" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /not on main or v4-develop/);
});

test("a prerelease is published with the npm tag rc and a release with latest", { skip }, () => {
  for (const [release, tag] of [["1.0.0-rc.1", "rc"], ["1.0.0", "latest"]]) {
    const run = withRelease(release, (source) => {
      writeFileSync(join(source, `0xcurvy-rs-core-wasm-${release}.tgz`), "");
      return publish(["wasm", source, "--dry-run"], { source, tools: { npm: 'echo "npm $*"' } });
    });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, new RegExp(`^npm publish .* --tag ${tag} --dry-run$`, "m"));
  }
});

test("check refuses a CI run that skipped the build and test jobs", { skip }, () => {
  const run = check({ rustJob: "skipped" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /skipped the build and test jobs/);
});
