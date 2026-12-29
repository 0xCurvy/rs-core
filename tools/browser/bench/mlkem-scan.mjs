// ML-KEM-1024 delivery timings in browser engines: view key generation, payer
// calls, and scans of announcements and portal records in both scan modes, on
// one thread.
//
// Usage: node tools/browser/bench/mlkem-scan.mjs <pkg-web-dir> [chromium firefox webkit]
//
// <pkg-web-dir> holds a `wasm-bindgen --target web` build of curvy-wasm
// (curvy_wasm.js and curvy_wasm_bg.wasm), for example crates/wasm/pkg-web from
// `scripts/build.sh wasm-web`. Prints one JSON report: microseconds per
// operation, the median of the runs.

import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, "../package.json"));
const playwright = require("playwright");
const [pkgDir, ...selected] = process.argv.slice(2);
if (!pkgDir) throw new Error("usage: node tools/browser/bench/mlkem-scan.mjs <pkg-web-dir> [chromium firefox webkit]");
const engines = selected.length ? selected : ["chromium", "firefox"];
if (engines.some((name) => !["chromium", "firefox", "webkit"].includes(name))) throw new Error("invalid engine");

const token = randomBytes(16).toString("hex");
const files = new Map([
  [`/${token}/`, { body: Buffer.from("<!doctype html><title>ML-KEM-1024 scan timings</title>"), type: "text/html" }],
  [`/${token}/curvy_wasm.js`, { body: await readFile(join(resolve(pkgDir), "curvy_wasm.js")), type: "text/javascript" }],
  [`/${token}/curvy_wasm_bg.wasm`, { body: await readFile(join(resolve(pkgDir), "curvy_wasm_bg.wasm")), type: "application/wasm" }],
]);
const server = createServer((req, res) => {
  const file = files.get(req.url);
  if (req.method !== "GET" || !file || req.headers.host !== `127.0.0.1:${server.address().port}`) {
    res.writeHead(404).end();
    return;
  }
  res
    .writeHead(200, {
      "Content-Type": file.type,
      "Cache-Control": "no-store",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
    })
    .end(file.body);
});
await new Promise((accept) => server.listen(0, "127.0.0.1", accept));
const url = `http://127.0.0.1:${server.address().port}/${token}/`;

async function measure({ url }) {
  const wasm = await import(`${url}curvy_wasm.js`);
  await wasm.default();
  const median = (values) => values.sort((a, b) => a - b)[Math.floor(values.length / 2)];
  const time = (runs, calls, body) => {
    for (let i = 0; i < Math.min(calls, 64); i++) body();
    const samples = [];
    for (let run = 0; run < runs; run++) {
      const start = performance.now();
      for (let i = 0; i < calls; i++) body();
      samples.push(((performance.now() - start) * 1000) / calls);
    }
    return Math.round(median(samples) * 100) / 100;
  };
  const me = wasm.MlKem1024ViewKey.fromViewKeySeed(new Uint8Array(64).fill(1));
  const other = wasm.MlKem1024ViewKey.fromViewKeySeed(new Uint8Array(64).fill(2));
  const outputs = [{ amount: "1000000", tokenId: 1 }];
  const send = (key) => wasm.mlkem1024SendPayment(key.viewPublicKey(), outputs).announcement;
  const mine = send(me);
  const foreign = send(other);
  const mineRecord = wasm.mlkem1024SendPortalRecord(me.viewPublicKey()).portalRecord;
  const foreignRecord = wasm.mlkem1024SendPortalRecord(other.viewPublicKey()).portalRecord;
  const page = Array.from({ length: 2000 }, (_, i) => send(i % 100 === 0 ? me : other));
  const otherPublicKey = other.viewPublicKey();
  const seed = new Uint8Array(64).fill(3);

  const results = {};
  results["view key from seed"] = time(5, 20, () => wasm.MlKem1024ViewKey.fromViewKeySeed(seed).free());
  results["send_payment, 1 output"] = time(5, 100, () => wasm.mlkem1024SendPayment(otherPublicKey, outputs));
  results["send_portal_record"] = time(5, 100, () => wasm.mlkem1024SendPortalRecord(otherPublicKey));
  for (const mode of ["conformant", "fast"]) {
    me.setScanMode(mode);
    results[`${mode}: announcement not mine`] = time(7, 500, () => me.scanAnnouncement(foreign));
    results[`${mode}: announcement mine, 1 output`] = time(7, 500, () => me.scanAnnouncement(mine));
    results[`${mode}: portal record not mine`] = time(7, 500, () => me.scanPortalRecord(foreignRecord));
    results[`${mode}: portal record mine`] = time(7, 500, () => me.scanPortalRecord(mineRecord));
    let found = 0;
    const perPage = time(5, 1, () => {
      found = me.scanAnnouncements(page).length;
    });
    if (found !== 20) throw new Error(`page scan found ${found}`);
    results[`${mode}: page of 2000, 1% mine, per announcement`] = Math.round((perPage / page.length) * 100) / 100;
  }
  me.free();
  other.free();
  return { userAgent: navigator.userAgent, crossOriginIsolated, results };
}

const report = { pkg: resolve(pkgDir), engines: [] };
try {
  for (const name of engines) {
    const browser = await playwright[name].launch({ headless: true });
    try {
      const page = await browser.newPage();
      await page.goto(url);
      const result = await page.evaluate(measure, { url });
      report.engines.push({ name, version: browser.version(), ...result });
    } finally {
      await browser.close();
    }
  }
} finally {
  server.close();
}
console.log(JSON.stringify(report, null, 2));
