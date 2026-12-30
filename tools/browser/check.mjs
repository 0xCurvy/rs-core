// CI driver. The interactive local check uses the Browser skill's live browser.
//
// Usage: node tools/browser/check.mjs [threaded] [portable] [--signet-v2]
//        [--compact-zkey] [--sparrow] [--bls12-381]
//
// `threaded` proves with crates/prover/pkg-web-threads (scripts/build.sh
// wasm-web-threads) on two Rayon workers; `portable` proves with
// crates/prover/pkg-web (scripts/build.sh wasm-web). With no mode both run,
// so both packages must already be built. The options say what the packages
// were built with, as scripts/build.sh npm-web and npm-web-threads build them,
// and each build must then do exactly that:
//
//   --signet-v2     prove from SIGNET version-2 graphs, raw and compressed
//   --compact-zkey  prove from compact zkeys
//   --sparrow       export and prove with the streaming provers (implies --signet-v2)
//   --bls12-381     export and prove with the BLS12-381 classes
//
// A build without an option must refuse what it enables, and must not export
// its classes. Besides the resident prover's checks, every page runs
// proof-suite.mjs, and each proof it returns is verified with snarkjs
// (verify-proofs.mjs; CURVY_REQUIRE_SNARKJS=1 makes it mandatory).
//
// Each mode then loads the core module (crates/wasm/pkg-web-threads or pkg-web)
// in a worker of a second page, core-check.html, and runs core-suite.mjs: with
// `threaded` it starts the module's own pool of two workers, and with
// --bls12-381 it also checks the notes tree and wrong-typed arguments. A worker that stalls fails
// the check after a deadline (core-check.mjs).
//
// CURVY_BROWSER_PKG_WEB and CURVY_BROWSER_PKG_WEB_THREADS substitute other prover
// package directories, and CURVY_BROWSER_CORE_PKG_WEB and
// CURVY_BROWSER_CORE_PKG_WEB_THREADS other core module directories (default: the
// `wasm/` sibling of a substituted prover directory laid out as `<out>/prover/pkg-*`).
// CURVY_BROWSER_ENGINES picks the browsers (default chromium,firefox; webkit
// also works, after `npx --prefix tools/browser playwright install webkit`).
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { request } from 'node:http';
import { chromium, firefox, webkit } from 'playwright';
import { verifyProofs } from './verify-proofs.mjs';
const port = 8127;
const origin = `http://127.0.0.1:${port}`;
const args = process.argv.slice(2);
const options = args.filter(arg => arg.startsWith('--'));
for (const option of options) assert.ok(['--signet-v2', '--compact-zkey', '--sparrow', '--bls12-381'].includes(option), `unknown option ${option}`);
const features = {signetV2: options.includes('--signet-v2') || options.includes('--sparrow'),
  compactZkey: options.includes('--compact-zkey')};
const suiteFeatures = {sparrow: options.includes('--sparrow'), bls12381: options.includes('--bls12-381')};
const modes = args.filter(arg => !arg.startsWith('--')).flatMap(arg => arg.split(',')).filter(Boolean);
if (!modes.length) modes.push('threaded', 'portable');
for (const mode of modes) assert.ok(['threaded', 'portable'].includes(mode), `unknown mode ${mode} (use threaded or portable)`);
const expectedThreads = {threaded: 2, portable: 1};
const watch = (page, errors) => {
  page.on('pageerror', error => { errors.push(String(error)); console.error(error); });
  page.on('console', message => console.error(`browser ${message.type()}: ${message.text()}`));
  page.on('requestfailed', request => console.error(`request failed: ${request.url()} ${request.failure()?.errorText}`));
};
// The core module's page: bulk trees and scans on its pool (none in a portable build),
// and with --bls12-381 the notes tree and its refusal of wrong-typed arguments. core-check.mjs fails a
// worker that stalls, so the wait here only bounds a page that never reports.
async function checkCore(browser, mode) {
  const page = await browser.newPage();
  try {
    const errors = [];
    watch(page, errors);
    const query = new URLSearchParams({mode, bls12381: suiteFeatures.bls12381 ? '1' : '0'});
    if (mode === 'threaded') query.set('threads', String(expectedThreads.threaded));
    await page.goto(`${origin}/tools/browser/core-check.html?${query}`);
    await page.getByRole('button', {name: 'Run core checks'}).click();
    try {
      await page.waitForFunction(() => !!document.querySelector('#result').dataset.state, undefined, {timeout: 300000});
    } catch (error) {
      console.error('Last browser state:', await page.locator('#result').innerText({timeout: 5000}).catch(String));
      throw error;
    }
    const report = JSON.parse(await page.locator('#result').innerText());
    assert.equal(report.passed, true, JSON.stringify(report));
    assert.equal(report.mode, mode);
    assert.equal(report.threads, mode === 'threaded' ? expectedThreads.threaded : 0);
    assert.equal(report.threaded, mode === 'threaded');
    assert.equal(report.bls12381, suiteFeatures.bls12381);
    assert.deepEqual(Object.keys(report.curves), suiteFeatures.bls12381 ? ['bn254', 'bls12381'] : ['bn254']);
    const {bn254, bls12381} = report.curves;
    assert.ok(bn254.scan.matches > 0 && bn254.trees.kinds.length === 4, JSON.stringify(bn254));
    if (suiteFeatures.bls12381) {
      assert.ok(bls12381.notesTree.roots > 0, JSON.stringify(bls12381));
      assert.ok(report.refusals.length > 1 && report.refusals.every(refusal => refusal.error && !refusal.runtime && !refusal.accepted),
        JSON.stringify(report.refusals));
    } else {
      assert.equal(report.refusals, undefined);
      assert.equal(report.exports, 0);
    }
    assert.deepEqual(errors, []);
    return report;
  } finally { await page.close(); }
}
const server = process.env.CURVY_BROWSER_EXTERNAL_SERVER ? null : spawn(process.execPath, ['tools/browser/serve.mjs'], { stdio: ['ignore', 'pipe', 'inherit'], env: {...process.env, PORT: String(port)} });
try {
  if (server) await new Promise((resolve, reject) => { server.stdout.once('data', resolve); server.once('error', reject); server.once('exit', code => reject(new Error(`server exited: ${code}`))); });
  const status = (headers, method = 'GET') => new Promise((resolve, reject) => {
    const req = request(`${origin}/tools/browser/proof-check.html`, { headers, method }, response => {
      response.resume(); resolve(response.statusCode);
    });
    req.on('error', reject).end();
  });
  for (const headers of [{ Host: 'attacker.invalid' }, { Origin: 'https://attacker.invalid' }]) {
    assert.equal(await status(headers), 403);
  }
  assert.equal(await status({}, 'POST'), 405);
  const engines = process.env.CURVY_BROWSER_ENGINES?.split(',') || ['chromium', 'firefox'];
  for (const name of engines) {
    const engine = {chromium, firefox, webkit}[name];
    assert.ok(engine, `unknown browser ${name}`);
    const browser = await engine.launch({headless: true});
    try {
      for (const mode of modes) {
        const page = await browser.newPage();
        try {
          const errors = [];
          watch(page, errors);
          const query = new URLSearchParams({mode, signetV2: features.signetV2 ? '1' : '0',
            compactZkey: features.compactZkey ? '1' : '0', sparrow: suiteFeatures.sparrow ? '1' : '0',
            bls12381: suiteFeatures.bls12381 ? '1' : '0'});
          if (mode === 'threaded') query.set('threads', String(expectedThreads.threaded));
          await page.goto(`${origin}/tools/browser/proof-check.html?${query}`);
          await page.getByRole('button', {name: 'Run proof checks'}).click();
          try {
            await page.waitForFunction(() => !!document.querySelector('#result').dataset.state, undefined, {timeout: 300000});
          } catch (error) {
            console.error('Last browser state:', await page.locator('#result').innerText({timeout: 5000}).catch(String));
            throw error;
          }
          const report = JSON.parse(await page.locator('#result').innerText());
          assert.equal(report.passed, true, JSON.stringify(report));
          assert.equal(report.mode, mode);
          assert.equal(report.threads, expectedThreads[mode]);
          assert.equal(report.selfVerified, true);
          assert.deepEqual(report.publicSignals, ['33']);
          for (const [feature, enabled] of Object.entries(features)) {
            assert.equal(report[feature], enabled ? 'proved' : 'refused', feature);
          }
          assert.deepEqual(errors, []);
          const {proofs, ...suite} = report.suite;
          assert.ok(proofs?.length, 'the proof suite returned no proofs');
          assert.deepEqual(Object.keys(suite.curves), suiteFeatures.bls12381 ? ['bn254', 'bls12-381'] : ['bn254']);
          const verification = await verifyProofs(proofs);
          console.log(JSON.stringify({browser: name, ...report, suite: {...suite, snarkjs: verification.snarkjs,
            verified: verification.verified}}));
        } finally { await page.close(); }
        console.log(JSON.stringify({browser: name, core: await checkCore(browser, mode)}));
      }
    } finally { await browser.close(); }
  }
} finally { server?.kill(); }
