import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

// Runs `scripts/check.sh ffi` with a stand-in for cbindgen first on PATH.
function ffiWith(cbindgen) {
  const directory = mkdtempSync(join(tmpdir(), "curvy check "));
  try {
    const tool = join(directory, "cbindgen");
    writeFileSync(tool, `#!/bin/sh\n${cbindgen}\n`);
    chmodSync(tool, 0o755);
    return spawnSync(join(root, "scripts/check.sh"), ["ffi"], {
      env: { ...process.env, PATH: `${directory}${delimiter}${process.env.PATH}` },
      encoding: "utf8",
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("a stale curvy.h fails the ffi check instead of skipping it", { skip: process.platform === "win32" }, () => {
  const run = ffiWith('[ "$1" = --version ] && { echo "cbindgen 0.29.4"; exit 0; }\nexit 2');
  assert.notEqual(run.status, 0, run.stderr);
  assert.notEqual(run.status, 77, "a failed verification must not be reported as a skip");
});

test("a missing cbindgen release skips the ffi check", { skip: process.platform === "win32" }, () => {
  const run = ffiWith('echo "cbindgen 0.0.0"');
  assert.equal(run.status, 77, run.stderr);
});
