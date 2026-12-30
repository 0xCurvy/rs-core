import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

// Runs build-wasm.sh with stand-ins for rustc, cargo and wasm-bindgen.
function build(directory, mode, environment) {
  const tools = join(directory, "tools");
  mkdirSync(tools, { recursive: true });
  const scripts = {
    rustc: 'case "$*" in *sysroot*) echo "/tool chains/stable" ;; *) echo "commit-hash: abc" ;; esac',
    cargo: 'printf %s "$CARGO_ENCODED_RUSTFLAGS" > "$FLAGS_FILE"; echo "$*" > "$FLAGS_FILE.args"',
    "wasm-bindgen": 'while [ "$1" != --out-dir ]; do shift; done; mkdir -p "$2"',
  };
  for (const [name, body] of Object.entries(scripts)) {
    writeFileSync(join(tools, name), `#!/bin/sh\n${body}\n`);
    chmodSync(join(tools, name), 0o755);
  }
  const flagsFile = join(directory, "flags");
  const run = spawnSync(join(root, "scripts/lib/build-wasm.sh"), mode, {
    env: {
      ...process.env,
      PATH: `${tools}${delimiter}${process.env.PATH}`,
      FLAGS_FILE: flagsFile,
      CURVY_WASM_OPT: "0",
      CURVY_WASM_OUT_DIR: join(directory, "out"),
      ...environment,
    },
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  return { flags: readFileSync(flagsFile, "utf8").split("\x1f"), cargo: readFileSync(`${flagsFile}.args`, "utf8") };
}

for (const [mode, suffix] of [[["nodejs"], "node"], [["web", "--threads"], "web-threads"]]) {
  test(`${suffix}: paths with spaces stay one compiler argument`, { skip: process.platform === "win32" }, () => {
    const directory = mkdtempSync(join(tmpdir(), "curvy build "));
    try {
      const stale = join(directory, "out/wasm", `pkg-${suffix}`, "stale.js");
      mkdirSync(dirname(stale), { recursive: true });
      writeFileSync(stale, "");
      const { flags, cargo } = build(directory, mode, { CARGO_HOME: "/cargo home" });
      assert.match(cargo, /curvy-wasm\/bn254/, "the build leaves the BN254 exports out");
      assert.ok(flags.includes("--remap-path-prefix=/cargo home=/cargo-home"), flags.join("|"));
      assert.ok(
        flags.includes("--remap-path-prefix=/tool chains/stable/lib/rustlib/src/rust=/rustc/abc"),
        flags.join("|"),
      );
      assert.equal(existsSync(stale), false, "a file from an earlier build stays in the output");
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
}
