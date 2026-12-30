// Assemble the browser wasm-bindgen output into a publishable npm package.
//
// The JS side of the protocol consumes this repo through npm, not through a
// sibling checkout: `crates.io` ships Rust source, and the JS glue only exists
// after `wasm-bindgen` runs. This script packages the four browser artifacts
// (`scripts/build.sh wasm-web` + `wasm-web-threads`) so the TypeScript SDK can
// depend on a version, not a working copy.
//
// Usage: node scripts/lib/build-npm.mjs [--out <dir>] [--pack] [--pack-dir <dir>]
//
// `--out` is where the package is assembled (default dist/npm) and `--pack-dir`
// where `--pack` writes the tarball (default the repository root). The wasm-bindgen
// output is read from CURVY_WASM_OUT_DIR (default crates), the package root
// scripts/lib/build-wasm.sh writes to.
//
// The generated package ships the wasm-bindgen output UNMODIFIED. Its
// `new URL('curvy_wasm_bg.wasm', import.meta.url)` and the Rayon helper's
// `new Worker(new URL('./workerHelpers.js', import.meta.url))` are the patterns
// every major bundler resolves natively - consumers must therefore keep this
// package out of their bundler's pre-bundling/optimization step (see README).

import { execFileSync } from "node:child_process";
import { appendFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { dependencyNotices } from "./dependency-notices.mjs";
import { marker, owner, validateOutput, publishOutput } from "./npm-output.mjs";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const args = process.argv.slice(2);
const outIndex = args.indexOf("--out");
if (outIndex !== -1 && (!args[outIndex + 1] || args[outIndex + 1].startsWith("--"))) {
  throw new Error("--out requires a directory");
}
const destination = resolve(repoRoot, outIndex === -1 ? "dist/npm" : args[outIndex + 1]);
validateOutput(destination, repoRoot);
const shouldPack = args.includes("--pack");
const packIndex = args.indexOf("--pack-dir");
if (packIndex !== -1 && (!args[packIndex + 1] || args[packIndex + 1].startsWith("--"))) {
  throw new Error("--pack-dir requires a directory");
}
const packDestination = resolve(repoRoot, packIndex === -1 ? "." : args[packIndex + 1]);
const packageRoot = process.env.CURVY_WASM_OUT_DIR || "crates";

const PACKAGE_NAME = "@0xcurvy/rs-core-wasm";

// One npm package, four entry points. All four artifacts MUST come from the
// same commit - a single tarball makes version skew structurally impossible
// instead of something a manifest has to assert.
const ENTRIES = [
  { subpath: "core", source: `${packageRoot}/wasm/pkg-web`, module: "curvy_wasm", threaded: false },
  { subpath: "core-threads", source: `${packageRoot}/wasm/pkg-web-threads`, module: "curvy_wasm", threaded: true },
  { subpath: "prover", source: `${packageRoot}/prover/pkg-web`, module: "curvy_prover", threaded: false },
  {
    subpath: "prover-threads",
    source: `${packageRoot}/prover/pkg-web-threads`,
    module: "curvy_prover",
    threaded: true,
  },
];

function workspaceVersion() {
  const cargoToml = readFileSync(join(repoRoot, "Cargo.toml"), "utf8");
  const workspacePackage = cargoToml.match(/\[workspace\.package\]([\s\S]*?)(?=\n\[|$)/)?.[1];
  const version = workspacePackage?.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
  if (!version) throw new Error("no [workspace.package] version in Cargo.toml");
  return version;
}

// The prover classes every shipped prover entry declares: the BN254 classes
// and the BLS12-381 classes (scripts/build.sh npm-web and npm-web-threads pass
// --sparrow and --bls12-381).
const PROVER_CLASSES = [
  "WasmWitnessGraph", "WasmProver", "WasmResidentProver", "WasmStreamingProver",
  "WasmBls12381WitnessGraph", "WasmBls12381Prover", "WasmBls12381ResidentProver", "WasmBls12381StreamingProver",
];

// The exports every shipped core entry declares beside the BN254 ones
// (scripts/build.sh npm-web and npm-web-threads pass --bls12-381).
const CORE_EXPORTS = JSON.parse(readFileSync(join(repoRoot, "crates/wasm/v4-exports.json"), "utf8"));

function assertBuilt({ subpath, source, module, threaded }) {
  const sourceDir = resolve(repoRoot, source);
  let present;
  try {
    present = readdirSync(sourceDir);
  } catch {
    throw new Error(`${source} is missing - run scripts/build.sh npm-web and npm-web-threads first`);
  }
  for (const required of [`${module}.js`, `${module}.d.ts`, `${module}_bg.wasm`]) {
    if (!present.includes(required)) throw new Error(`${source}/${required} is missing`);
  }
  if (module === "curvy_prover") {
    const declarations = readFileSync(join(sourceDir, `${module}.d.ts`), "utf8");
    for (const name of PROVER_CLASSES) {
      if (!declarations.includes(`export class ${name} `)) {
        throw new Error(`${source}/${module}.d.ts does not declare ${name} - build it with scripts/build.sh npm-web and npm-web-threads`);
      }
    }
  }
  if (module === "curvy_wasm") {
    const declarations = readFileSync(join(sourceDir, `${module}.d.ts`), "utf8");
    for (const name of threaded ? [...CORE_EXPORTS, "initThreadPool"] : CORE_EXPORTS) {
      const declaration = /^[A-Z]/.test(name) ? `export class ${name} ` : `export function ${name}(`;
      if (!declarations.includes(declaration)) {
        throw new Error(`${source}/${module}.d.ts does not declare ${name} - build it with scripts/build.sh npm-web and npm-web-threads`);
      }
    }
  }
  // scripts/lib/build-wasm.sh remaps the build machine's paths out of the module.
  const wasm = readFileSync(join(sourceDir, `${module}_bg.wasm`));
  for (const buildPath of [homedir(), repoRoot]) {
    if (wasm.includes(buildPath)) {
      throw new Error(`${source}/${module}_bg.wasm contains the build path ${buildPath}`);
    }
  }
  if (!threaded) return sourceDir;

  // The Rayon helper self-spawns as a module Worker and re-imports its own
  // package via `../../..`. That relative directory import is why every entry
  // gets its own package.json below.
  const snippets = readdirSync(join(sourceDir, "snippets")).filter((entry) =>
    entry.startsWith("wasm-bindgen-rayon-"),
  );
  if (snippets.length !== 1) {
    throw new Error(`expected exactly one Rayon snippet in ${source}/snippets, found ${snippets.length}`);
  }
  const helper = readFileSync(join(sourceDir, "snippets", snippets[0], "src/workerHelpers.js"), "utf8");
  if (!helper.includes("new Worker(new URL('./workerHelpers.js', import.meta.url)")) {
    throw new Error(`${source} Rayon helper no longer self-spawns via import.meta.url`);
  }
  if (!helper.includes("await import('../../..')")) {
    throw new Error(`${source} Rayon helper no longer re-imports its package via '../../..'`);
  }
  return sourceDir;
}

const version = workspaceVersion();
// Validate every input before staging, and preserve the previous output if
// packaging fails. The final rename is the only operation exposing new output.
for (const entry of ENTRIES) assertBuilt(entry);
mkdirSync(dirname(destination), { recursive: true });
const outDir = mkdtempSync(join(dirname(destination), ".curvy-npm-"));
try {

const exportsMap = { "./package.json": "./package.json" };

for (const entry of ENTRIES) {
  const sourceDir = assertBuilt(entry);
  const targetDir = join(outDir, entry.subpath);
  cpSync(sourceDir, targetDir, { recursive: true });

  // Per-entry package.json. Two jobs: it makes the Rayon helper's `../../..`
  // resolve to this entry's glue, and it scopes `sideEffects` so a bundler
  // cannot tree-shake the snippet's worker message handlers away (the blanket
  // `"sideEffects": false` wasm-pack emits is exactly the bug the helper's own
  // comments warn about).
  writeFileSync(
    join(targetDir, "package.json"),
    `${JSON.stringify(
      {
        name: `${PACKAGE_NAME}-${entry.subpath}`,
        version,
        type: "module",
        main: `./${entry.module}.js`,
        module: `./${entry.module}.js`,
        types: `./${entry.module}.d.ts`,
        exports: {
          ".": { types: `./${entry.module}.d.ts`, default: `./${entry.module}.js` },
          [`./${entry.module}_bg.wasm`]: `./${entry.module}_bg.wasm`,
          "./package.json": "./package.json",
        },
        sideEffects: entry.threaded ? ["./snippets/**"] : false,
      },
      null,
      2,
    )}\n`,
  );

  exportsMap[`./${entry.subpath}`] = {
    types: `./${entry.subpath}/${entry.module}.d.ts`,
    default: `./${entry.subpath}/${entry.module}.js`,
  };
  // The raw binary is part of the public surface: Node reads its bytes off disk
  // (no fetch of file: URLs) and bundlers may want it via a `?url` import.
  exportsMap[`./${entry.subpath}/${entry.module}_bg.wasm`] =
    `./${entry.subpath}/${entry.module}_bg.wasm`;
}

writeFileSync(
  join(outDir, "package.json"),
  `${JSON.stringify(
    {
      name: PACKAGE_NAME,
      version,
      description: "Browser WebAssembly builds of the Curvy Rust core and Groth16 prover",
      license: "MIT",
      repository: { type: "git", url: "git+https://github.com/0xCurvy/rs-core.git" },
      homepage: "https://github.com/0xCurvy/rs-core",
      bugs: { url: "https://github.com/0xCurvy/rs-core/issues" },
      keywords: ["curvy", "wasm", "webassembly", "zero-knowledge", "groth16", "bls12-381", "babyjubjub", "poseidon"],
      type: "module",
      sideEffects: ["./*/snippets/**"],
      publishConfig: { access: "public", provenance: true },
      exports: exportsMap,
      files: ENTRIES.map((entry) => entry.subpath).concat(["README.md", "LICENSE", "THIRD-PARTY-NOTICES.md"]),
      engines: { node: ">=20" },
    },
    null,
    2,
  )}\n`,
);

for (const file of ["LICENSE", "THIRD-PARTY-NOTICES.md"]) {
  cpSync(join(repoRoot, file), join(outDir, file));
}
appendFileSync(
  join(outDir, "THIRD-PARTY-NOTICES.md"),
  `\n${dependencyNotices(["curvy-wasm", "curvy-prover"], "wasm32-unknown-unknown")}`,
);
cpSync(join(repoRoot, "bindings/wasm/README.md"), join(outDir, "README.md"));

writeFileSync(join(outDir, marker), owner);
publishOutput(outDir, destination, repoRoot);
} finally {
  rmSync(outDir, { recursive: true, force: true });
}
if (shouldPack) {
  mkdirSync(packDestination, { recursive: true });
  execFileSync("npm", ["pack", "--ignore-scripts", "--pack-destination", packDestination], { cwd: destination, stdio: "inherit" });
}
console.log(`assembled ${PACKAGE_NAME}@${version} in ${destination}`);
