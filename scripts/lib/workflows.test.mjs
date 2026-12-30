import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const workflows = join(root, ".github/workflows");

test("CI passed needs every other job of ci.yml", () => {
  const ci = readFileSync(join(workflows, "ci.yml"), "utf8");
  const jobs = [...ci.slice(ci.indexOf("\njobs:\n")).matchAll(/^  ([a-z0-9-]+):$/gm)].map((match) => match[1]);
  const gate = ci.slice(ci.indexOf("\n  ci-passed:\n"));
  const needs = [...gate.matchAll(/^      - ([a-z0-9-]+)$/gm)].map((match) => match[1]);
  assert.deepEqual(needs.sort(), jobs.filter((job) => job !== "ci-passed").sort());
});

test("every action is pinned by commit", () => {
  for (const name of readdirSync(workflows)) {
    for (const [, action] of readFileSync(join(workflows, name), "utf8").matchAll(/^\s*(?:- )?uses: (\S+)/gm)) {
      assert.match(action, /@[0-9a-f]{40}$/, `${name}: ${action}`);
    }
  }
});

test("ci-changes.sh tells documentation from code", { skip: process.platform === "win32" }, () => {
  const directory = mkdtempSync(join(tmpdir(), "curvy changes "));
  const git = (...args) =>
    execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], {
      cwd: directory,
      encoding: "utf8",
    }).trim();
  const commit = () => {
    git("add", ".");
    git("commit", "-qm", "change");
    return git("rev-parse", "HEAD");
  };
  const write = (file) => {
    mkdirSync(dirname(join(directory, file)), { recursive: true });
    writeFileSync(join(directory, file), `${file}\n`);
  };
  const changes = (base) =>
    execFileSync(join(root, "scripts/lib/ci-changes.sh"), [base], { cwd: directory, encoding: "utf8" })
      .trim()
      .split("\n");
  try {
    git("init", "-q");
    write("src.rs");
    let base = commit();
    for (const [file, code, core] of [
      ["docs/notes.md", false, false],
      ["crates/core/README.md", true, true],
      ["crates/prover/src/lib.rs", true, false],
      ["crates/core/src/lib.rs", true, true],
      ["Cargo.lock", true, true],
    ]) {
      write(file);
      const head = commit();
      assert.deepEqual(changes(base), [`code=${code}`, `core=${core}`], file);
      base = head;
    }
    renameSync(join(directory, "src.rs"), join(directory, "src.md"));
    commit();
    assert.deepEqual(changes(base), ["code=true", "core=false"], "a source file renamed to Markdown");
    assert.deepEqual(changes("0".repeat(40)), ["code=true", "core=true"]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
