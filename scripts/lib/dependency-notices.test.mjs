import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { dependencyNotices } from "./dependency-notices.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

test("the notices name the linked crates and carry their licence texts", () => {
  const notices = dependencyNotices(["curvy-node"], "x86_64-unknown-linux-gnu");
  assert.match(notices, /^- libloading \S+: ISC$/m);
  assert.match(notices, /^- bip39 \S+: CC0-1\.0$/m);
  assert.match(notices, /Permission is hereby granted/);
  assert.doesNotMatch(notices, /^- curvy-/m);
  assert.doesNotMatch(notices, /^- napi-build /m, "a build dependency is not linked");
});

test("every licence deny.toml allows is named by every notices file", () => {
  const allow = readFileSync(join(root, "deny.toml"), "utf8").match(/^allow = \[([\s\S]*?)^\]/m)[1];
  const licences = [...allow.matchAll(/"([^"]+)"/g)].map((match) => match[1]);
  const files = [
    "THIRD-PARTY-NOTICES.md",
    ...readdirSync(join(root, "crates")).map((name) => `crates/${name}/THIRD-PARTY-NOTICES.md`),
  ];
  let checked = 0;
  for (const file of files) {
    let text;
    try {
      text = readFileSync(join(root, file), "utf8");
    } catch {
      continue;
    }
    checked += 1;
    const section = text.slice(text.indexOf("## Runtime dependencies")).replace(/\s+/g, " ");
    for (const licence of licences) assert.ok(section.includes(licence), `${file} does not name ${licence}`);
  }
  assert.ok(checked >= 5);
});
