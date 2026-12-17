// Tests of the proof suite's fixtures and helpers; they need no WebAssembly
// module and no browser. `scripts/check.sh js` runs them.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { bls12381Fixture, bls12381LargeFixture } from './fixture-bls12-381.mjs';
import { nodeIo } from './node-proof-check.mjs';
import {
  CURVES, MemoryCache, buildManifest, decodeWtns, encodeWtns, loadCases, loadLargeCase, zkeySections,
} from './proof-suite.mjs';
import { findSnarkjs } from './verify-proofs.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

test('each fixture file matches its pin and its witness', async () => {
  const cases = await loadCases(nodeIo);
  assert.deepEqual(Object.keys(cases), ['bn254', 'bls12-381']);
  assert.deepEqual(cases.bn254.assignment, [1n, 33n, 3n, 11n]);
  assert.deepEqual(cases.bn254.publicSignals, ['33']);
  assert.equal(cases['bls12-381'].assignment.length, 12);
  assert.deepEqual(cases['bls12-381'].publicSignals.length, 3);
  for (const { zkey, wtns } of Object.values(cases)) {
    assert.ok(zkey.length > 0 && wtns.length > 0);
  }
});

test('the large BLS12-381 fixture matches its pins, its witness and its snarkjs proof', async () => {
  const large = await loadLargeCase(nodeIo);
  assert.equal(large.assignment.length, bls12381LargeFixture.assignmentSize);
  assert.deepEqual(large.publicSignals.length, bls12381LargeFixture.numPublic);
  assert.deepEqual(JSON.parse(large.input), { x: '123456789', k: '11' });
  assert.equal(large.assignment[3], 123456789n);
  assert.equal(sha256(encodeWtns(large.assignment, CURVES['bls12-381'].prime)), bls12381LargeFixture.wtnsSha256);
});

test('a witness encodes to the snarkjs .wtns format and decodes back', async () => {
  const wtns = new Uint8Array(readFileSync(new URL('../../crates/prover/testdata/bls12-381/fixture.wtns', import.meta.url)));
  const { prime, values } = decodeWtns(wtns);
  assert.equal(prime, CURVES['bls12-381'].prime);
  assert.equal(sha256(encodeWtns(values, prime)), bls12381Fixture.wtnsSha256);
  assert.equal(sha256(wtns), bls12381Fixture.wtnsSha256);
});

test('the committed BLS12-381 manifest is the zkey chunk manifest of its zkey', async () => {
  const zkey = await nodeIo.read(bls12381Fixture.files.zkey);
  const committed = await nodeIo.read(bls12381Fixture.files.manifest);
  const built = await buildManifest(zkey);
  assert.deepEqual(built.bytes, committed);
  assert.equal(built.sha256, bls12381Fixture.manifestSha256);
  assert.equal(new TextDecoder().decode(built.bytes.subarray(0, 8)), 'CVYZKM01');
});

test('zkey sections are found by id', async () => {
  for (const [file, expected] of [['multiplier.zkey', 10], [bls12381Fixture.files.zkey, 10]]) {
    const sections = zkeySections(await nodeIo.read(file));
    assert.equal(sections.size, expected);
    assert.ok(sections.get(9).length > 0);
  }
});

test('the in-memory cache behaves as the Cache API the adapter uses', async () => {
  const cache = new MemoryCache();
  assert.equal(await cache.match('https://curvy.test/a'), undefined);
  await cache.put('https://curvy.test/a', new Response(Uint8Array.of(1, 2, 3), { headers: { 'x-test': 'yes' } }));
  const hit = await cache.match(new Request('https://curvy.test/a'));
  assert.deepEqual(new Uint8Array(await hit.arrayBuffer()), Uint8Array.of(1, 2, 3));
  assert.equal(hit.headers.get('x-test'), 'yes');
  assert.equal((await cache.keys()).length, 1);
  assert.equal(await cache.delete('https://curvy.test/a'), true);
  assert.equal(await cache.delete('https://curvy.test/a'), false);
});

test('snarkjs verifies the committed large BLS12-381 proof when it is installed', async t => {
  if (!findSnarkjs()) return t.skip('snarkjs is not installed under tools/*/node_modules');
  const { verifyProofs } = await import('./verify-proofs.mjs');
  const read = file => JSON.parse(readFileSync(new URL(`../../crates/prover/testdata/bls12-381/${file}`, import.meta.url), 'utf8'));
  const result = await verifyProofs([{
    curve: 'bls12-381', key: 'bls12-381-large', label: 'committed',
    proof: read('large.snarkjs-proof.json'), publicSignals: read('large.snarkjs-public.json'),
  }]);
  assert.deepEqual(result, { snarkjs: true, verified: 2 });
});

test('snarkjs verifies the committed BLS12-381 proof when it is installed', async t => {
  if (!findSnarkjs()) return t.skip('snarkjs is not installed under tools/*/node_modules');
  const { verifyProofs } = await import('./verify-proofs.mjs');
  const proof = JSON.parse(readFileSync(new URL('../../crates/prover/testdata/bls12-381/snarkjs-proof.json', import.meta.url), 'utf8'));
  const publicSignals = JSON.parse(readFileSync(new URL('../../crates/prover/testdata/bls12-381/snarkjs-public.json', import.meta.url), 'utf8'));
  const result = await verifyProofs([{ curve: 'bls12-381', label: 'committed', proof, publicSignals }]);
  assert.deepEqual(result, { snarkjs: true, verified: 2 });
});
