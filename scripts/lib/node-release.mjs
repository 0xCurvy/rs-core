// Builds and assembles @0xcurvy/rs-core-node and its platform packages.
//
//   node scripts/lib/node-release.mjs                  every target, then assemble
//                                                      (Apple Silicon Mac with Docker)
//   node scripts/lib/node-release.mjs build <target>   one target, into
//                                                      bindings/node/release/artifacts
//   node scripts/lib/node-release.mjs assemble         the npm tarballs from the
//                                                      four binaries there, into
//                                                      bindings/node/release/tarballs
//
// <target> is darwin-arm64 (on an Apple Silicon Mac), linux-x64, linux-arm64 or
// windows-x64 (the last three in Docker, with Dockerfile.release).
import { createHash } from "node:crypto";
import {
  appendFileSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

import { dependencyNotices } from "./dependency-notices.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const packageDir = join(root, "bindings/node");
const dockerfile = join(packageDir, "Dockerfile.release");
const releaseDir = join(packageDir, "release");
const artifactsDir = join(releaseDir, "artifacts");
const tarballDir = join(releaseDir, "tarballs");
const npmEnvironment = { npm_config_cache: join(tmpdir(), "curvy-rs-core-node-npm-cache") };

const targets = [
  {
    filename: "curvy_rs_core_node.darwin-arm64.node",
    id: "darwin-arm64",
    triple: "aarch64-apple-darwin",
    format: /Mach-O 64-bit.*arm64/i,
    host: true,
    npmDirectory: "darwin-arm64",
    packageName: "@0xcurvy/rs-core-node-darwin-arm64",
  },
  {
    filename: "curvy_rs_core_node.linux-x64-gnu.node",
    id: "linux-x64",
    triple: "x86_64-unknown-linux-gnu",
    format: /ELF 64-bit.*x86-64/i,
    dockerPlatform: "linux/amd64",
    npmDirectory: "linux-x64-gnu",
    packageName: "@0xcurvy/rs-core-node-linux-x64-gnu",
  },
  {
    filename: "curvy_rs_core_node.linux-arm64-gnu.node",
    id: "linux-arm64",
    triple: "aarch64-unknown-linux-gnu",
    format: /ELF 64-bit.*(?:ARM aarch64|aarch64)/i,
    dockerPlatform: "linux/arm64",
    npmDirectory: "linux-arm64-gnu",
    packageName: "@0xcurvy/rs-core-node-linux-arm64-gnu",
  },
  {
    filename: "curvy_rs_core_node.win32-x64-msvc.node",
    id: "windows-x64",
    triple: "x86_64-pc-windows-msvc",
    format: /PE32\+.*x86-64.*Windows/i,
    dockerPlatform: "linux/amd64",
    npmDirectory: "win32-x64-msvc",
    packageName: "@0xcurvy/rs-core-node-win32-x64-msvc",
    // Cross-compiled in a Linux container, where it can be neither loaded nor tested.
    untested: true,
  },
];

const [command, id, ...rest] = process.argv.slice(2);
if (command === "build" && rest.length === 0) {
  const target = targets.find((candidate) => candidate.id === id);
  if (!target) throw new Error(`unknown target ${id}: use ${targets.map((item) => item.id).join(", ")}`);
  build(target);
} else if (command === "assemble" && id === undefined) {
  assemble();
} else if (command === undefined) {
  rmSync(releaseDir, { recursive: true, force: true });
  for (const target of targets) build(target);
  assemble();
  for (const target of targets.filter((candidate) => candidate.untested)) warnUntested(target);
} else {
  throw new Error("usage: node scripts/lib/node-release.mjs [build <target> | assemble]");
}

function build(target) {
  mkdirSync(artifactsDir, { recursive: true });
  const destination = join(artifactsDir, target.filename);
  console.log(`\n==> Building ${target.id}`);
  if (target.host) {
    if (process.platform !== "darwin" || process.arch !== "arm64") {
      throw new Error(`${target.id} builds on an Apple Silicon Mac; got ${process.platform}-${process.arch}`);
    }
    run("npm", ["ci", "--ignore-scripts"], packageDir, npmEnvironment);
    rmSync(join(packageDir, target.filename), { force: true });
    console.log(`linker and SDK:`);
    run("ld", ["-v"], root);
    run("xcrun", ["--show-sdk-version"], root);
    run(
      "npm",
      ["run", "build", "--", "--target", target.triple, "--", "--locked"],
      packageDir,
      { MACOSX_DEPLOYMENT_TARGET: "11.0", CARGO_ENCODED_RUSTFLAGS: releaseRustflags() },
    );
    run("npm", ["test"], packageDir);
    copyFileSync(join(packageDir, target.filename), destination);
  } else {
    const outputDir = mkdtempSync(join(tmpdir(), "curvy-node-release-"));
    try {
      run(
        "docker",
        [
          "buildx",
          "build",
          "--platform",
          target.dockerPlatform,
          "--file",
          dockerfile,
          "--target",
          "artifact",
          "--build-arg",
          `NODE_RELEASE_TARGET=${target.id}`,
          "--output",
          `type=local,dest=${outputDir}`,
          root,
        ],
        root,
      );
      copyFileSync(findFile(outputDir, target.filename), destination);
    } finally {
      rmSync(outputDir, { recursive: true, force: true });
    }
  }
  verifyBinary(target, destination);
}

function assemble() {
  for (const target of targets) verifyBinary(target, join(artifactsDir, target.filename));
  run("npm", ["ci", "--ignore-scripts"], packageDir, npmEnvironment);
  run("npm", ["run", "package:metadata"], packageDir);
  for (const filename of [
    "package.json",
    "index.js",
    "index.d.ts",
    "README.md",
    "LICENSE",
    "THIRD-PARTY-NOTICES.md",
  ]) {
    copyFileSync(join(packageDir, filename), join(releaseDir, filename));
  }

  const napi = ["--no-install", "napi"];
  const npmDirs = ["--cwd", releaseDir, "--npm-dir", "npm"];
  run("npx", [...napi, "create-npm-dirs", ...npmDirs], packageDir);
  run("npx", [...napi, "artifacts", ...npmDirs, "--output-dir", "artifacts"], packageDir);
  run("npx", [...napi, "pre-publish", ...npmDirs, "--no-gh-release", "--skip-optional-publish"], packageDir);

  const releasePackage = JSON.parse(readFileSync(join(releaseDir, "package.json"), "utf8"));
  rmSync(tarballDir, { recursive: true, force: true });
  mkdirSync(tarballDir);
  for (const target of targets) {
    if (releasePackage.optionalDependencies?.[target.packageName] !== releasePackage.version) {
      throw new Error(`${target.packageName} is not pinned to ${releasePackage.version}`);
    }
    const directory = join(releaseDir, "npm", target.npmDirectory);
    copyFileSync(join(releaseDir, "LICENSE"), join(directory, "LICENSE"));
    copyFileSync(join(releaseDir, "THIRD-PARTY-NOTICES.md"), join(directory, "THIRD-PARTY-NOTICES.md"));
    appendFileSync(
      join(directory, "THIRD-PARTY-NOTICES.md"),
      `\n${dependencyNotices(["curvy-node"], target.triple)}`,
    );
    const manifestPath = join(directory, "package.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files = [...new Set([...(manifest.files ?? []), "LICENSE", "THIRD-PARTY-NOTICES.md"])];
    // npm provenance requires the repository the package is built from.
    manifest.repository = releasePackage.repository;
    writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    const packed = pack(directory);
    if (!packed.files.some((file) => file.path === target.filename)) {
      throw new Error(`${target.filename} is missing from ${target.packageName}`);
    }
  }
  const packed = pack(releaseDir);
  for (const target of targets) {
    if (packed.files.some((file) => file.path === target.filename)) {
      throw new Error(`${target.filename} leaked into the root loader package`);
    }
  }

  console.log(`\nRelease packages ready in ${tarballDir}:`);
  console.log(`  ${packed.name}@${packed.version}`);
  for (const target of targets) console.log(`  ${target.packageName}@${packed.version}`);
}

function pack(directory) {
  const report = capture(
    "npm",
    ["pack", "--ignore-scripts", "--json", "--pack-destination", tarballDir],
    directory,
    npmEnvironment,
  );
  return JSON.parse(report)[0];
}

// The binary names dependency and standard-library sources by these prefixes instead of this
// machine's paths, which include its home directory. They replace RUSTFLAGS from the environment
// rather than add to it, so local flags never reach a published binary. Dockerfile.release sets
// the same prefixes for the other three.
function releaseRustflags() {
  const sysroot = capture("rustc", ["--print", "sysroot"], root).trim();
  const commit = capture("rustc", ["-vV"], root).match(/^commit-hash: (\S+)$/m)?.[1];
  if (!commit) throw new Error("rustc -vV printed no commit-hash");
  const cargoHome = process.env.CARGO_HOME || join(homedir(), ".cargo");
  // The separator CARGO_ENCODED_RUSTFLAGS takes, so that a path with a space stays one argument.
  return [
    `--remap-path-prefix=${cargoHome}=/cargo-home`,
    `--remap-path-prefix=${sysroot}/lib/rustlib/src/rust=/rustc/${commit}`,
  ].join("\x1f");
}

function warnUntested(target) {
  console.warn(
    `\nWARNING: ${target.filename} was cross-compiled in a Linux container and has NOT been ` +
      "loaded or tested. Smoke-test it on a Windows x64 host before publishing " +
      `${target.packageName}: copy bindings/node/release/npm/${target.npmDirectory}/` +
      `${target.filename} into bindings/node of this checkout and run ` +
      "`npm ci --ignore-scripts && npm test` (see the package README, \"Releasing\").",
  );
}

function run(command, args, cwd, extraEnv = {}) {
  execFileSync(command, args, {
    cwd,
    env: { ...process.env, ...extraEnv },
    stdio: "inherit",
  });
}

function capture(command, args, cwd, extraEnv = {}) {
  return execFileSync(command, args, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...extraEnv },
    stdio: ["ignore", "pipe", "inherit"],
  });
}

function findFile(directory, filename) {
  const found = findFileOrNull(directory, filename);
  if (found) return found;
  throw new Error(`${filename} was not exported below ${directory}`);
}

function findFileOrNull(directory, filename) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      const nested = findFileOrNull(path, filename);
      if (nested) return nested;
    } else if (entry.name === filename) {
      return path;
    }
  }
  return null;
}

function verifyBinary(target, path) {
  const size = statSync(path).size;
  if (size < 1_000_000) throw new Error(`${target.filename} is unexpectedly small (${size} bytes)`);
  const description = capture("file", ["-b", path], root).trim();
  if (!target.format.test(description)) {
    throw new Error(`${target.filename} has unexpected format: ${description}`);
  }
  const bytes = readFileSync(path);
  for (const buildPath of [homedir(), root]) {
    if (bytes.includes(buildPath)) {
      throw new Error(`${target.filename} contains the build path ${buildPath}`);
    }
  }
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  console.log(`  ${target.filename}`);
  console.log(`    ${description}`);
  console.log(`    sha256=${sha256}`);
}
