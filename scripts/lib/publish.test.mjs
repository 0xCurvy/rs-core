import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const version = readFileSync(join(root, "Cargo.toml"), "utf8").match(
  /\[workspace\.package\][\s\S]*?\nversion = "([^"]+)"/,
)[1];
const skip = process.platform === "win32" || spawnSync("jq", ["--version"]).status !== 0;

function publish(args, { environment = {}, tools = {} } = {}) {
  const directory = mkdtempSync(join(tmpdir(), "curvy publish "));
  try {
    for (const [name, body] of Object.entries(tools)) {
      writeFileSync(join(directory, name), `#!/bin/sh\n${body}\n`);
      chmodSync(join(directory, name), 0o755);
    }
    const env = { ...process.env, ...environment, PATH: `${directory}${delimiter}${process.env.PATH}` };
    if (!("GITHUB_ACTIONS" in environment)) delete env.GITHUB_ACTIONS;
    delete env.GITHUB_STEP_SUMMARY;
    return spawnSync(join(root, "scripts/publish.sh"), args, { env, encoding: "utf8" });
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

// `check` as the release workflow runs it, with a commit that is on main.
function check({ onMain = true, rustJob = "success" }) {
  const git = `case "$1" in
  status | fetch) ;;
  cat-file) echo tag ;;
  rev-parse) echo 1111111 ;;
  merge-base) exit ${onMain ? 0 : 1} ;;
esac`;
  const gh = `case "$2" in
  list) echo '[{"databaseId":7,"headSha":"1111111","status":"completed","conclusion":"success"}]' ;;
  view) echo '{"jobs":[{"name":"Rust quality and native build","conclusion":"${rustJob}"}]}' ;;
esac`;
  return publish(["check"], {
    environment: { GITHUB_ACTIONS: "true", GITHUB_REF_NAME: `v${version}` },
    tools: { git, gh },
  });
}

test("check passes a tagged commit on main whose CI ran in full", { skip }, () => {
  const run = check({});
  assert.equal(run.status, 0, run.stderr);
});

test("check refuses a commit that is not on main", { skip }, () => {
  const run = check({ onMain: false });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /not on main/);
});

test("check refuses a CI run that skipped the build and test jobs", { skip }, () => {
  const run = check({ rustJob: "skipped" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /skipped the build and test jobs/);
});
