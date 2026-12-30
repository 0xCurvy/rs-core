// Proof checks of the prover WASM module, written once for Node.js and browsers.
//
// `runSuite(wasm, io, features)` proves each curve's fixture through every class
// the build exports and records the proofs for an independent verifier
// (verify-proofs.mjs):
//
//   BN254        multiplier fixture: WasmWitnessGraph, WasmProver, WasmResidentProver
//                and, with `sparrow`, WasmStreamingProver
//   BLS12-381    crates/prover/testdata/bls12-381: WasmBls12381WitnessGraph,
//                WasmBls12381Prover, WasmBls12381ResidentProver and, with
//                `sparrow`, WasmBls12381StreamingProver; and, with
//                `compactZkey`, the 4264-constraint circuit `large.circom`
//                through WasmBls12381ResidentProver, whose A, B, C and H
//                queries exceed the 4096 points at which the SIMD MSM and the
//                FFT kernels of a `--simd` build take effect
//
// `features` says what the build contains, so the suite checks that a class
// the build lacks is absent and that an artifact it cannot read is refused:
//
//   signetV2     SIGNET version-2 graphs (implied by `sparrow`)
//   compactZkey  compact zkeys
//   sparrow      the streaming provers and `sageCacheVersion`
//   bls12381     the BLS12-381 classes
//
// A parameter declared `string` or `number` takes only that type: the BLS12-381
// classes, and the streaming class of either curve, refuse any other value with
// an ordinary `Error` that names the parameter and leaves the object usable.
//
// `io.read(path)` resolves a path under crates/prover/testdata to bytes, and
// `io.cache()` returns (or resolves to) an empty Cache-API-shaped object
// (`caches.open` in a browser, `MemoryCache` elsewhere).
import { bls12381Fixture, bls12381LargeFixture } from './fixture-bls12-381.mjs';
import { fixture as bn254Fixture } from './fixture.mjs';
import {
  authenticateResponse,
  deleteCachedSagePrograms,
  loadOrCompileStreamingProver,
  proveManifestResponse,
  proveResponse,
  sha256Hex,
} from '../../crates/prover/js/sparrow-cache-api.mjs';

const BN254_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const BLS12_381_PRIME = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
const MANIFEST_CHUNK_BYTES = 64 * 1024;

const base64 = (value) => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const zeros = '00'.repeat(32);

function concat(parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u32le(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

function u64le(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), true);
  return out;
}

function bigToBytes(value, length, littleEndian) {
  const out = new Uint8Array(length);
  let rest = BigInt(value);
  for (let i = 0; i < length; i++, rest >>= 8n) out[littleEndian ? i : length - 1 - i] = Number(rest & 0xffn);
  if (rest !== 0n) throw new Error(`value does not fit in ${length} bytes`);
  return out;
}

function bytesToBig(bytes, littleEndian) {
  let value = 0n;
  const ordered = littleEndian ? Array.from(bytes).reverse() : Array.from(bytes);
  for (const byte of ordered) value = (value << 8n) | BigInt(byte);
  return value;
}

const copy = (bytes) => Uint8Array.from(bytes);
const flipped = (bytes, index) => {
  const out = copy(bytes);
  out[index] ^= 1;
  return out;
};

/** A snarkjs `.wtns` witness: the field elements, little-endian, in `n8` bytes. */
export function encodeWtns(values, prime, n8 = 32) {
  const header = concat([u32le(n8), bigToBytes(prime, n8, true), u32le(values.length)]);
  const body = concat(values.map((value) => bigToBytes(value, n8, true)));
  return concat([
    new TextEncoder().encode('wtns'), u32le(2), u32le(2),
    u32le(1), u64le(header.length), header,
    u32le(2), u64le(body.length), body,
  ]);
}

/** The prime and the elements of a `.wtns` witness. */
export function decodeWtns(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (new TextDecoder().decode(bytes.subarray(0, 4)) !== 'wtns') throw new Error('not a wtns file');
  const sections = new Map();
  let offset = 12;
  for (let i = 0; i < view.getUint32(8, true); i++) {
    const length = Number(view.getBigUint64(offset + 4, true));
    sections.set(view.getUint32(offset, true), bytes.subarray(offset + 12, offset + 12 + length));
    offset += 12 + length;
  }
  const header = sections.get(1);
  const n8 = new DataView(header.buffer, header.byteOffset).getUint32(0, true);
  const count = new DataView(header.buffer, header.byteOffset).getUint32(4 + n8, true);
  const body = sections.get(2);
  const values = [];
  for (let i = 0; i < count; i++) values.push(bytesToBig(body.subarray(i * n8, (i + 1) * n8), true));
  return { prime: bytesToBig(header.subarray(4, 4 + n8), true), values };
}

/** The zkey chunk manifest (`CVYZKM01`) of `zkey` and its SHA-256. */
export async function buildManifest(zkey, chunkBytes = MANIFEST_CHUNK_BYTES) {
  const hashes = [];
  for (let offset = 0; offset < zkey.length; offset += chunkBytes) {
    hashes.push(await sha256Hex(zkey.subarray(offset, offset + chunkBytes)));
  }
  const bytes = concat([
    new TextEncoder().encode('CVYZKM01'), u32le(1), u32le(chunkBytes), u64le(zkey.length),
    Uint8Array.from(hex2bytes(await sha256Hex(zkey))), u32le(hashes.length),
    ...hashes.map((hash) => Uint8Array.from(hex2bytes(hash))),
  ]);
  return { bytes, sha256: await sha256Hex(bytes) };
}

function hex2bytes(value) {
  return value.match(/../g).map((pair) => parseInt(pair, 16));
}

/**
 * SHA-256 of a snarkjs verification key as `verifyingKeyDigest` computes it:
 * the curve's tag, the affine alpha, beta, gamma and delta points and the IC
 * length and points, coordinates big-endian in `fqBytes` bytes.
 */
export async function verifyingKeyDigest(vk, { vkTag, fqBytes }) {
  const fq = (value) => bigToBytes(BigInt(value), fqBytes, false);
  const g1 = ([x, y, z]) => {
    if (z !== '1') throw new Error('expected an affine G1 point');
    return concat([fq(x), fq(y)]);
  };
  const g2 = ([[x0, x1], [y0, y1], z]) => {
    if (z[0] !== '1' || z[1] !== '0') throw new Error('expected an affine G2 point');
    return concat([fq(x0), fq(x1), fq(y0), fq(y1)]);
  };
  return sha256Hex(concat([
    new TextEncoder().encode(vkTag), g1(vk.vk_alpha_1), g2(vk.vk_beta_2), g2(vk.vk_gamma_2),
    g2(vk.vk_delta_2), u32le(vk.IC.length), ...vk.IC.map(g1),
  ]));
}

/** The byte offset and length of each section of a snarkjs zkey. */
export function zkeySections(zkey) {
  const view = new DataView(zkey.buffer, zkey.byteOffset, zkey.byteLength);
  const sections = new Map();
  let offset = 12;
  for (let i = 0; i < view.getUint32(8, true); i++) {
    const length = Number(view.getBigUint64(offset + 4, true));
    sections.set(view.getUint32(offset, true), { offset: offset + 12, length });
    offset += 12 + length;
  }
  return sections;
}

/** An in-memory stand-in for a Cache API `Cache` (the adapter's contract). */
export class MemoryCache {
  #entries = new Map();

  async match(request) {
    const entry = this.#entries.get(new Request(request).url);
    return entry && new Response(entry.bytes, { headers: entry.headers });
  }

  async put(request, response) {
    this.#entries.set(new Request(request).url, {
      bytes: new Uint8Array(await response.arrayBuffer()),
      headers: [...response.headers],
    });
  }

  async delete(request) {
    return this.#entries.delete(new Request(request).url);
  }

  async keys() {
    return [...this.#entries.keys()].map((url) => new Request(url));
  }
}

/** The fixture of each curve: its classes and the facts every proof must match. */
export const CURVES = {
  bn254: {
    id: 'bn254',
    label: 'BN254',
    snarkjsCurve: 'bn128',
    prime: BN254_PRIME,
    fqBytes: 32,
    vkTag: 'CVYVK\0\0\0',
    verifyingKeyDigest: 'b550c07c390e3122b682edc04afb8c590bbc66172f19d1a42ac7051f15442838',
    classes: {
      graph: 'WasmWitnessGraph',
      plain: 'WasmProver',
      resident: 'WasmResidentProver',
      streaming: 'WasmStreamingProver',
    },
    input: { a: '3', b: '11' },
    publicSignals: ['33'],
    assignment: [1n, 33n, 3n, 11n],
    numConstraints: 1,
    numPublic: 1,
    async load(read) {
      return {
        zkey: await read('multiplier.zkey'),
        zkeySha256: bn254Fixture.zkeySha256,
        compact: await read('multiplier.czkey'),
        compactSha256: bn254Fixture.compactZkeySha256,
        graph: base64(bn254Fixture.graph),
        graphSha256: bn254Fixture.graphSha256,
        graphV2: base64(bn254Fixture.graphV2),
        graphV2Sha256: bn254Fixture.graphV2Sha256,
        graphV2Zstd: base64(bn254Fixture.graphV2Zstd),
        graphV2ZstdSha256: bn254Fixture.graphV2ZstdSha256,
        vk: JSON.parse(new TextDecoder().decode(await read('multiplier.vk.json'))),
      };
    },
  },
  'bls12-381': {
    id: 'bls12-381',
    label: 'BLS12-381',
    snarkjsCurve: 'bls12381',
    prime: BLS12_381_PRIME,
    fqBytes: 48,
    vkTag: 'CVYVK381',
    verifyingKeyDigest: bls12381Fixture.verifyingKeyDigest,
    classes: {
      graph: 'WasmBls12381WitnessGraph',
      plain: 'WasmBls12381Prover',
      resident: 'WasmBls12381ResidentProver',
      streaming: 'WasmBls12381StreamingProver',
    },
    input: { x: '3', y: '11' },
    numConstraints: 9,
    numPublic: 3,
    async load(read) {
      const f = bls12381Fixture;
      const json = async (path) => JSON.parse(new TextDecoder().decode(await read(path)));
      return {
        zkey: await read(f.files.zkey),
        zkeySha256: f.zkeySha256,
        compact: await read(f.files.compact),
        compactSha256: f.compactZkeySha256,
        graph: await read(f.files.graph),
        graphSha256: f.graphSha256,
        graphV2: await read(f.files.graphV2),
        graphV2Sha256: f.graphV2Sha256,
        graphV2Zstd: await read(f.files.graphV2Zstd),
        graphV2ZstdSha256: f.graphV2ZstdSha256,
        manifest: await read(f.files.manifest),
        wtns: await read(f.files.wtns),
        vk: await json(f.files.vk),
        publicSignals: await json(f.files.publicSignals),
      };
    },
  },
};

function makeAsserts() {
  let count = 0;
  const serialize = (value) => JSON.stringify(value, (_, item) => (typeof item === 'bigint' ? `${item}n` : item));
  const messageOf = (error) => String(error?.message ?? error);
  const accepted = (message) => new Error(`${message}: was accepted`);
  const unexpected = (message, text) => new Error(`${message}: refused with an unexpected error: ${text}`);
  return {
    get count() { return count; },
    ok(condition, message) {
      count++;
      if (!condition) throw new Error(message);
    },
    same(actual, expected, message) {
      count++;
      const [a, e] = [serialize(actual), serialize(expected)];
      if (a !== e) throw new Error(`${message}: expected ${e}, got ${a}`);
    },
    /** `operation` must throw, with a message matching `pattern`. */
    refuses(operation, pattern, message) {
      count++;
      try {
        const result = operation();
        result?.free?.();
      } catch (error) {
        const text = messageOf(error);
        if (pattern && !pattern.test(text)) throw unexpected(message, text);
        return text;
      }
      throw accepted(message);
    },
    async refusesAsync(operation, pattern, message) {
      count++;
      try {
        (await operation())?.free?.();
      } catch (error) {
        const text = messageOf(error);
        if (pattern && !pattern.test(text)) throw unexpected(message, text);
        return text;
      }
      throw accepted(message);
    },
  };
}

/**
 * Run the checks for every curve the build exports and return
 * `{ features, curves, checks, proofs }`. Each proof is
 * `{ curve, key, label, proof, publicSignals }` for `verifyProofs`; `key` names
 * the verification key it verifies under.
 */
export async function runSuite(wasm, io, features = {}) {
  const f = { signetV2: false, compactZkey: false, sparrow: false, bls12381: false, ...features };
  f.signetV2 = f.signetV2 || f.sparrow;
  const t = makeAsserts();
  const run = { wasm, io, f, t, proofs: [] };
  const has = (name) => typeof wasm[name] === 'function';

  for (const curve of Object.values(CURVES)) {
    const present = curve.id === 'bn254' || f.bls12381;
    const { graph, plain, resident, streaming } = curve.classes;
    for (const name of [graph, plain, resident]) {
      t.ok(has(name) === present, `${name} is ${present ? 'missing' : 'exported by a build without it'}`);
    }
    t.ok(has(streaming) === (present && f.sparrow), `${streaming} does not match the sparrow feature`);
  }
  t.ok(has('sageCacheVersion') === f.sparrow, 'sageCacheVersion does not match the sparrow feature');

  const curves = {};
  const cases = {};
  for (const id of ['bn254', ...(f.bls12381 ? ['bls12-381'] : [])]) {
    const before = t.count;
    const c = (cases[id] = await loadCase(run, CURVES[id]));
    await checkGraph(run, c);
    await checkPlain(run, c);
    await checkResident(run, c);
    if (id === 'bls12-381') await checkLarge(run);
    if (f.sparrow) await checkStreaming(run, c);
    await checkArgumentTypes(run, c);
    curves[id] = { checks: t.count - before, proofs: run.proofs.filter((p) => p.curve === id).length };
  }
  if (f.bls12381) await checkCrossCurve(run, cases);
  return { features: f, curves, checks: t.count, proofs: run.proofs };
}

/**
 * The fixtures of the named curves as the checks use them, with each file
 * checked against its pin. Needs no WebAssembly module.
 */
export async function loadCases(io, ids = Object.keys(CURVES)) {
  const run = { io, t: makeAsserts() };
  const cases = {};
  for (const id of ids) cases[id] = await loadCase(run, CURVES[id]);
  return cases;
}

/**
 * A curve's fixture as the checks use it: its files, checked against their
 * pins, the witness and the input.
 */
async function loadCase({ io, t }, curve) {
  const c = { curve, ...(await curve.load((path) => io.read(path))) };
  const pinned = [
    ['zkey', c.zkey, c.zkeySha256], ['compact zkey', c.compact, c.compactSha256], ['graph', c.graph, c.graphSha256],
    ['v2 graph', c.graphV2, c.graphV2Sha256], ['zstd v2 graph', c.graphV2Zstd, c.graphV2ZstdSha256],
  ];
  if (c.wtns) pinned.push(['witness', c.wtns, bls12381Fixture.wtnsSha256]);
  if (c.manifest) pinned.push(['manifest', c.manifest, bls12381Fixture.manifestSha256]);
  for (const [name, bytes, pin] of pinned) t.same(await sha256Hex(bytes), pin, `${curve.label} ${name} does not match its pin`);
  t.same(await verifyingKeyDigest(c.vk, curve), curve.verifyingKeyDigest,
    `${curve.label} verification key does not match the pinned digest`);

  if (c.wtns) {
    const witness = decodeWtns(c.wtns);
    t.same(witness.prime, curve.prime, `${curve.label} witness prime`);
    c.assignment = witness.values;
  } else {
    c.assignment = curve.assignment;
    c.publicSignals = curve.publicSignals;
  }
  t.same(c.assignment.slice(1, 1 + c.publicSignals.length).map(String), c.publicSignals, `${curve.label} witness publics`);
  const wtns = encodeWtns(c.assignment, curve.prime);
  if (c.wtns) t.same(hex(wtns), hex(c.wtns), `${curve.label} witness encoding`);
  c.wtns = wtns;
  c.input = JSON.stringify(curve.input);
  c.assignmentStrings = c.assignment.map(String);
  const manifest = await buildManifest(c.zkey);
  if (c.manifest) t.same(hex(c.manifest), hex(manifest.bytes), `${curve.label} manifest does not match the zkey`);
  c.manifest = manifest.bytes;
  c.manifestSha256 = manifest.sha256;
  return c;
}

/**
 * The large BLS12-381 circuit as the checks use it: its files, checked against
 * their pins, the witness and the input.
 */
async function loadLarge({ io, t }) {
  const f = bls12381LargeFixture;
  const curve = CURVES['bls12-381'];
  const text = async (name) => new TextDecoder().decode(await io.read(f.files[name]));
  const l = {
    curve,
    key: 'bls12-381-large',
    compact: await io.read(f.files.compact),
    graph: await io.read(f.files.graph),
    wtns: await io.read(f.files.wtns),
    vk: JSON.parse(await text('vk')),
    publicSignals: JSON.parse(await text('publicSignals')),
    input: JSON.stringify(JSON.parse(await text('input'))),
  };
  for (const [name, bytes, pin] of [
    ['compact zkey', l.compact, f.compactZkeySha256], ['graph', l.graph, f.graphSha256], ['witness', l.wtns, f.wtnsSha256],
  ]) {
    t.same(await sha256Hex(bytes), pin, `${curve.label} large circuit ${name} does not match its pin`);
  }
  t.same(await verifyingKeyDigest(l.vk, curve), f.verifyingKeyDigest,
    `${curve.label} large circuit verification key does not match the pinned digest`);
  const witness = decodeWtns(l.wtns);
  t.same(witness.prime, curve.prime, `${curve.label} large circuit witness prime`);
  t.same(witness.values.length, f.assignmentSize, `${curve.label} large circuit witness length`);
  l.assignment = witness.values;
  l.assignmentStrings = witness.values.map(String);
  t.same(l.assignmentStrings.slice(1, 1 + l.publicSignals.length), l.publicSignals, `${curve.label} large circuit witness publics`);
  return l;
}

/**
 * The fixture of the large circuit and its files, each checked against its pin.
 * Needs no WebAssembly module.
 */
export async function loadLargeCase(io) {
  return loadLarge({ io, t: makeAsserts() });
}

/**
 * The 4264-constraint circuit through the BLS12-381 resident prover: a compact
 * zkey and a SIGNET graph, a witness from the graph that equals snarkjs's, and
 * a proof whose queries are large enough for the MSM and FFT kernels a `--simd`
 * build adds. Only the compact zkey is committed, so a build without
 * `compact-zkey` must refuse it and has nothing else to prove.
 */
async function checkLarge(run) {
  const { wasm, f, t } = run;
  const l = await loadLarge(run);
  const { curve } = l;
  const fixture = bls12381LargeFixture;
  const where = `${curve.label} large circuit`;
  const Graph = wasm[curve.classes.graph];
  const Resident = wasm[curve.classes.resident];

  const graph = new Graph(l.graph, fixture.graphSha256, false);
  try {
    t.same(graph.assignmentSize, fixture.assignmentSize, `${where}: assignment size`);
    t.same(JSON.parse(graph.calculate(l.input)), l.assignmentStrings, `${where}: the graph's witness is snarkjs's`);
  } finally { graph.free(); }

  if (!f.compactZkey) {
    t.refuses(() => new Resident(l.compact, fixture.compactZkeySha256, l.graph, fixture.graphSha256), null,
      `${where}: a build without compact-zkey took a compact zkey`);
    return;
  }
  t.refuses(() => new Resident(l.compact, fixture.zkeySha256, l.graph, fixture.graphSha256), null,
    `${where}: a compact zkey under the raw zkey pin`);
  t.refuses(() => new Resident(l.compact, fixture.compactZkeySha256, l.graph, '00'.repeat(32)), null,
    `${where}: wrong graph pin`);
  const prover = new Resident(l.compact, fixture.compactZkeySha256, l.graph, fixture.graphSha256);
  try {
    t.same(prover.numConstraints, fixture.numConstraints, `${where}: constraints`);
    t.same(prover.numPublic, fixture.numPublic, `${where}: public signals`);
    t.same(prover.verifyingKeyDigest, fixture.verifyingKeyDigest, `${where}: key digest`);
    record(run, l, 'resident prover, large circuit', prover.prove(l.input));
  } finally { prover.free(); }
}

function record({ proofs, t }, c, label, bundle) {
  const { curve } = c;
  const parsed = typeof bundle === 'string' ? JSON.parse(bundle) : bundle;
  t.same(parsed.proof?.protocol, 'groth16', `${curve.label} ${label}: protocol`);
  t.same(parsed.proof?.curve, curve.snarkjsCurve, `${curve.label} ${label}: curve`);
  for (const point of ['pi_a', 'pi_b', 'pi_c']) t.ok(Array.isArray(parsed.proof?.[point]), `${curve.label} ${label}: ${point}`);
  t.same(parsed.publicSignals, c.publicSignals, `${curve.label} ${label}: public signals`);
  proofs.push({ curve: curve.id, key: c.key ?? curve.id, label, proof: parsed.proof, publicSignals: parsed.publicSignals });
}

const packBigEndian = (values) => concat(values.map((value) => bigToBytes(value, 32, false)));

const V2_FORMS = (c) => [['raw', c.graphV2, c.graphV2Sha256], ['zstd', c.graphV2Zstd, c.graphV2ZstdSha256]];

async function checkGraph({ wasm, f, t }, c) {
  const { curve } = c;
  const Graph = wasm[curve.classes.graph];
  const where = `${curve.label} witness graph`;
  const graph = new Graph(c.graph, c.graphSha256, false);
  try {
    t.same(graph.assignmentSize, c.assignment.length, `${where}: assignment size`);
    t.same(JSON.parse(graph.calculate(c.input)), c.assignmentStrings, `${where}: assignment`);
    t.same(hex(graph.calculatePacked(c.input)), hex(packBigEndian(c.assignment)), `${where}: packed assignment`);
    t.refuses(() => graph.calculate('{'), null, `${where}: malformed input`);
  } finally { graph.free(); }
  new Graph(c.graph, c.graphSha256, true).free();
  t.refuses(() => new Graph(c.graph, zeros, false), null, `${where}: wrong pin`);
  t.refuses(() => new Graph(c.graph.subarray(0, c.graph.length - 1), c.graphSha256, false), null, `${where}: truncated graph`);

  for (const [form, bytes, pin] of V2_FORMS(c)) {
    if (!f.signetV2) {
      t.refuses(() => new Graph(bytes, pin, false), /format version 2/, `${where}: a build without signet-v2 took a ${form} v2 graph`);
      continue;
    }
    const v2 = new Graph(bytes, pin, false);
    try {
      t.same(JSON.parse(v2.calculate(c.input)), c.assignmentStrings, `${where}: ${form} v2 assignment`);
    } finally { v2.free(); }
  }
}

async function checkPlain(run, c) {
  const { wasm, t } = run;
  const { curve } = c;
  const Plain = wasm[curve.classes.plain];
  const where = `${curve.label} prover`;
  const prover = new Plain(c.zkey, c.zkeySha256);
  try {
    t.same(prover.numConstraints, curve.numConstraints, `${where}: constraints`);
    t.same(prover.numPublic, curve.numPublic, `${where}: public signals`);
    if ('verifyingKeyDigest' in prover) t.same(prover.verifyingKeyDigest, curve.verifyingKeyDigest, `${where}: key digest`);
    record(run, c, 'plain prover', prover.prove(c.wtns));
    const unsatisfied = c.assignment.map((value, index) => (index === 1 ? value + 1n : value));
    t.refuses(() => prover.prove(encodeWtns(unsatisfied, curve.prime)), null, `${where}: unsatisfied witness`);
    t.refuses(() => prover.prove(c.wtns.subarray(0, c.wtns.length - 1)), null, `${where}: truncated witness`);
    t.refuses(() => prover.prove(new Uint8Array()), null, `${where}: empty witness`);
    const other = curve.id === 'bn254' ? BLS12_381_PRIME : BN254_PRIME;
    t.refuses(() => prover.prove(encodeWtns(c.assignment, other)), null, `${where}: witness over the other field`);
  } finally { prover.free(); }
  t.refuses(() => new Plain(c.zkey, zeros), null, `${where}: wrong pin`);
  const truncated = c.zkey.subarray(0, c.zkey.length - 1);
  const truncatedSha256 = await sha256Hex(truncated);
  t.refuses(() => new Plain(truncated, truncatedSha256), null, `${where}: truncated zkey under its own pin`);
}

async function checkResident(run, c) {
  const { wasm, f, t } = run;
  const { curve } = c;
  const Resident = wasm[curve.classes.resident];
  const where = `${curve.label} resident prover`;
  const prover = new Resident(c.zkey, c.zkeySha256, c.graph, c.graphSha256);
  try {
    t.same(prover.numConstraints, curve.numConstraints, `${where}: constraints`);
    t.same(prover.numPublic, curve.numPublic, `${where}: public signals`);
    t.same(prover.mode, 'resident', `${where}: mode`);
    t.same(prover.profile, 'HAWK', `${where}: profile`);
    t.same(prover.verifyingKeyDigest, curve.verifyingKeyDigest, `${where}: key digest`);
    record(run, c, 'resident prover', prover.prove(c.input));
    t.refuses(() => prover.prove('{'), null, `${where}: malformed input`);
  } finally { prover.free(); }
  t.refuses(() => new Resident(c.zkey, zeros, c.graph, c.graphSha256), null, `${where}: wrong key pin`);
  t.refuses(() => new Resident(c.zkey, c.zkeySha256, c.graph, zeros), null, `${where}: wrong graph pin`);

  // An interior point of the H query, re-pinned: only parsing or
  // self-verification can stop it, and no proof may come back.
  const h = zkeySections(c.zkey).get(9);
  const tampered = flipped(c.zkey, h.offset + 2 * curve.fqBytes + 1);
  const tamperedSha256 = await sha256Hex(tampered);
  let tamperedProof;
  let tamperedError;
  try {
    const bad = new Resident(tampered, tamperedSha256, c.graph, c.graphSha256);
    try { tamperedProof = bad.prove(c.input); } finally { bad.free(); }
  } catch (error) { tamperedError = error; }
  t.ok(tamperedProof === undefined, `${where}: a corrupted proving key produced a proof`);
  t.ok(tamperedError, `${where}: a corrupted proving key was not refused`);

  if (f.compactZkey) {
    t.refuses(() => new Resident(c.compact, c.zkeySha256, c.graph, c.graphSha256), null,
      `${where}: a compact zkey under the raw zkey pin`);
    const compact = new Resident(c.compact, c.compactSha256, c.graph, c.graphSha256);
    try {
      t.same(compact.verifyingKeyDigest, curve.verifyingKeyDigest, `${where}: the compact zkey loaded a different key`);
      record(run, c, 'resident prover, compact zkey', compact.prove(c.input));
    } finally { compact.free(); }
    const damaged = flipped(c.compact, c.compact.length - 1);
    const damagedSha256 = await sha256Hex(damaged);
    t.refuses(() => new Resident(damaged, damagedSha256, c.graph, c.graphSha256), null,
      `${where}: a corrupted compact zkey under its own pin`);
  } else {
    t.refuses(() => new Resident(c.compact, c.compactSha256, c.graph, c.graphSha256), null,
      `${where}: a build without compact-zkey took a compact zkey`);
  }

  for (const [form, bytes, pin] of V2_FORMS(c)) {
    if (!f.signetV2) {
      t.refuses(() => new Resident(c.zkey, c.zkeySha256, bytes, pin), /format version 2/,
        `${where}: a build without signet-v2 took a ${form} v2 graph`);
      continue;
    }
    const v2 = new Resident(c.zkey, c.zkeySha256, bytes, pin);
    try {
      record(run, c, `resident prover, ${form} SIGNET v2 graph`, v2.prove(c.input));
    } finally { v2.free(); }
  }
}

/** Frame `zkey` into the active proof of `prover`, `piece` bytes per push. */
function frameByHand(prover, zkey, piece) {
  prover.beginZkey(zkey.subarray(0, 12));
  let offset = 12;
  while (offset < zkey.length) {
    const header = zkey.subarray(offset, offset + 12);
    const length = Number(new DataView(header.buffer, header.byteOffset, 12).getBigUint64(4, true));
    prover.beginZkeySection(header);
    for (let at = offset + 12; at < offset + 12 + length; at += piece) {
      prover.pushZkeySectionChunk(zkey.subarray(at, Math.min(at + piece, offset + 12 + length)));
    }
    prover.endZkeySection();
    offset += 12 + length;
  }
  return prover.finishProof();
}

/** Push `zkey` through an active manifest proof in manifest-sized chunks. */
function pushManifestChunks(prover, zkey) {
  for (let at = 0; at < zkey.length; at += MANIFEST_CHUNK_BYTES) {
    prover.pushManifestZkeyChunk(zkey.slice(at, at + MANIFEST_CHUNK_BYTES));
  }
}

async function checkStreaming(run, c) {
  const { wasm, f, t } = run;
  const { curve } = c;
  const Streaming = wasm[curve.classes.streaming];
  const name = curve.classes.streaming;
  const where = `${curve.label} streaming prover`;
  const { zkey, input } = c;
  const create = (graph = c.graph, graphPin = c.graphSha256, batch = false) =>
    new Streaming(graph, graphPin, c.zkeySha256, batch);
  const released = new RegExp(`construct a new ${name}\\b`);
  const corrupt = flipped(zkey, zkey.length - 1);

  // Construction, getters and the begin-time preconditions.
  const prover = create();
  try {
    t.same(prover.assignmentSize, c.assignment.length, `${where}: assignment size`);
    t.ok(prover.sageSlots > 0, `${where}: SAGE slots`);
    t.same([prover.mode, prover.profile], ['streaming', 'SPARROW'], `${where}: mode and profile`);
    t.same([prover.zkeyAuthenticated, prover.proofActive, prover.graphReleased], [false, false, false], `${where}: initial state`);
    t.refuses(() => prover.beginProof(input), /authenticate the zkey/, `${where}: begin before authentication`);
    t.refuses(() => prover.beginOneShotProof(input), /authenticate the zkey/, `${where}: one-shot before authentication`);
    t.refuses(() => prover.finishProof(), /no SPARROW proof/, `${where}: finish without a proof`);
    t.refuses(() => prover.beginZkey(zkey.subarray(0, 12)), /no SPARROW proof/, `${where}: frame without a proof`);
    t.refuses(() => prover.pushManifestZkeyChunk(new Uint8Array(1)), /no manifest-authenticated proof/, `${where}: push without a manifest proof`);
    t.refuses(() => prover.finishManifestProof(), /no manifest-authenticated proof/, `${where}: finish without a manifest proof`);

    // Whole-file authentication in uneven pieces, then a hand-framed proof.
    for (let at = 0; at < zkey.length; at += 777) prover.authenticateZkeyChunk(zkey.subarray(at, at + 777));
    t.same(prover.finishZkeyAuthentication(), BigInt(zkey.length), `${where}: authenticated length`);
    t.ok(prover.zkeyAuthenticated, `${where}: authenticated`);
    t.refuses(() => prover.authenticateZkeyChunk(zkey.subarray(0, 1)), /resetZkeyAuthentication/, `${where}: authenticate twice`);
    t.refuses(() => prover.finishZkeyAuthentication(), /already complete/, `${where}: finish twice`);
    prover.beginProof(input);
    t.ok(prover.proofActive, `${where}: proof active`);
    t.refuses(() => prover.beginProof(input), /already active/, `${where}: begin during a proof`);
    t.refuses(() => prover.resetZkeyAuthentication(), /abortProof/, `${where}: reset during a proof`);
    record(run, c, 'streaming prover, framed by hand', frameByHand(prover, zkey, 61));
    t.ok(!prover.proofActive, `${where}: proof finished`);

    // The adapter: a response-authenticated, checked second pass, repeatedly.
    t.same(await authenticateResponse(prover, new Response(zkey)), BigInt(zkey.length), `${where}: adapter authentication`);
    record(run, c, 'streaming prover, framed', await proveResponse(prover, input, new Response(zkey)));
    record(run, c, 'streaming prover, framed again', await proveResponse(prover, input, new Response(zkey)));
    await t.refusesAsync(() => proveResponse(prover, input, new Response(corrupt)), /changed after authentication/,
      `${where}: a zkey changed after authentication`);
    t.ok(!prover.proofActive, `${where}: a failed stream aborts its proof`);
    record(run, c, 'streaming prover, framed after a failed stream', await proveResponse(prover, input, new Response(zkey)));
    prover.beginProof(input);
    prover.abortProof();
    prover.abortProof();
    t.ok(!prover.proofActive && !prover.graphReleased, `${where}: abort`);
    prover.resetZkeyAuthentication();
    t.ok(!prover.zkeyAuthenticated, `${where}: reset`);
  } finally { prover.free(); }

  // A digest mismatch restarts the pass; the zkey can then be fed again.
  const restarting = create();
  try {
    restarting.authenticateZkeyChunk(corrupt);
    t.refuses(() => restarting.finishZkeyAuthentication(), /restarted/, `${where}: corrupted zkey`);
    t.ok(!restarting.zkeyAuthenticated, `${where}: not authenticated after a mismatch`);
    restarting.authenticateZkeyChunk(zkey);
    t.same(restarting.finishZkeyAuthentication(), BigInt(zkey.length), `${where}: authentication after a restart`);
  } finally { restarting.free(); }

  // One-shot: invalid input keeps the graph, a begin releases it.
  const oneShot = create();
  try {
    await authenticateResponse(oneShot, new Response(zkey));
    t.refuses(() => oneShot.beginOneShotProof('{'), null, `${where}: invalid one-shot input`);
    t.ok(!oneShot.graphReleased && !oneShot.proofActive, `${where}: invalid input keeps the graph`);
    record(run, c, 'streaming prover, one-shot', await proveResponse(oneShot, input, new Response(zkey), undefined, true));
    t.ok(oneShot.graphReleased, `${where}: one-shot releases the graph`);
    for (const begin of [() => oneShot.beginProof(input), () => oneShot.beginOneShotProof(input),
      () => oneShot.beginOneShotManifestProof(input, c.manifest, c.manifestSha256), () => oneShot.compiledSageProgram()]) {
      t.refuses(begin, released, `${where}: use after release`);
    }
  } finally { oneShot.free(); }

  // Manifest proofs: raw pushes, the adapter, a wrong pin and a corrupted chunk.
  const manifest = create();
  try {
    t.refuses(() => manifest.beginOneShotManifestProof(input, c.manifest, zeros), /manifest SHA-256 mismatch/, `${where}: wrong manifest pin`);
    t.refuses(() => manifest.beginOneShotManifestProof(input, flipped(c.manifest, 70), c.manifestSha256), /manifest SHA-256 mismatch/,
      `${where}: corrupted manifest`);
    t.ok(!manifest.graphReleased, `${where}: a refused manifest keeps the graph`);
    manifest.beginOneShotManifestProof(input, c.manifest, c.manifestSha256);
    t.ok(manifest.proofActive && manifest.graphReleased, `${where}: manifest proof active`);
    pushManifestChunks(manifest, zkey);
    record(run, c, 'streaming prover, manifest', manifest.finishManifestProof());
    t.ok(!manifest.proofActive, `${where}: manifest proof finished`);
  } finally { manifest.free(); }
  const manifestAdapter = create();
  try {
    record(run, c, 'streaming prover, manifest through the adapter',
      await proveManifestResponse(manifestAdapter, input, c.manifest, c.manifestSha256, new Response(zkey)));
  } finally { manifestAdapter.free(); }
  const manifestCorrupt = create();
  try {
    await t.refusesAsync(() => proveManifestResponse(manifestCorrupt, input, c.manifest, c.manifestSha256, new Response(corrupt)),
      /chunk 0 SHA-256 mismatch/, `${where}: a corrupted manifest chunk`);
    t.ok(!manifestCorrupt.proofActive, `${where}: a failed manifest stream aborts its proof`);
  } finally { manifestCorrupt.free(); }

  // MSM tuning, the batch profile and SIGNET version-2 graphs.
  for (const [window, chunk] of [[5, 3], [0, 65536], [12, 1]]) {
    const tuned = Streaming.fromSignetWithConfig(c.graph, c.graphSha256, c.zkeySha256, false, window, chunk);
    try {
      tuned.beginOneShotManifestProof(input, c.manifest, c.manifestSha256);
      pushManifestChunks(tuned, zkey);
      record(run, c, `streaming prover, ${window}-bit windows, ${chunk}-point chunks`, tuned.finishManifestProof());
    } finally { tuned.free(); }
  }
  for (const [window, chunk] of [[3, 65536], [17, 65536], [13, 0], [13, 2_000_000]]) {
    t.refuses(() => Streaming.fromSignetWithConfig(c.graph, c.graphSha256, c.zkeySha256, false, window, chunk), null,
      `${where}: ${window}-bit windows, ${chunk}-point chunks`);
  }
  const batch = create(c.graph, c.graphSha256, true);
  try {
    await authenticateResponse(batch, new Response(zkey));
    record(run, c, 'streaming prover, batch profile', await proveResponse(batch, input, new Response(zkey)));
  } finally { batch.free(); }
  for (const [form, bytes, pin] of V2_FORMS(c)) {
    if (!f.signetV2) continue;
    const v2 = create(bytes, pin);
    try {
      v2.beginOneShotManifestProof(input, c.manifest, c.manifestSha256);
      pushManifestChunks(v2, zkey);
      record(run, c, `streaming prover, ${form} SIGNET v2 graph`, v2.finishManifestProof());
    } finally { v2.free(); }
  }

  // Pins: the graph, and a zkey pin that is not a digest.
  t.refuses(() => create(c.graph, zeros), null, `${where}: wrong graph pin`);
  t.refuses(() => new Streaming(c.graph, c.graphSha256, 'zz', false), null, `${where}: malformed zkey pin`);
  await checkCompiledSage(run, c, create);
}

/** The derived SAGE program: serialize, load, refuse a mismatched pin, and cache. */
async function checkCompiledSage(run, c, create) {
  const { wasm, io, t } = run;
  const { curve } = c;
  const Streaming = wasm[curve.classes.streaming];
  const where = `${curve.label} streaming prover SAGE program`;
  const { input, zkey } = c;
  const version = wasm.sageCacheVersion();
  t.ok(Number.isSafeInteger(version) && version > 0, `${where}: cache version ${version}`);

  const compiler = create();
  const program = compiler.compiledSageProgram();
  const [assignmentSize, sageSlots] = [compiler.assignmentSize, compiler.sageSlots];
  compiler.free();
  const programSha256 = await sha256Hex(program);
  const prove = (prover, label) => {
    try {
      t.same([prover.assignmentSize, prover.sageSlots], [assignmentSize, sageSlots], `${where}: ${label} shape`);
      prover.beginOneShotManifestProof(input, c.manifest, c.manifestSha256);
      pushManifestChunks(prover, zkey);
      record(run, c, label, prover.finishManifestProof());
    } finally { prover.free(); }
  };
  prove(Streaming.fromCompiledSage(program, programSha256, c.graphSha256, c.zkeySha256, false), 'streaming prover, compiled SAGE program');
  prove(Streaming.fromCompiledSageWithConfig(program, programSha256, c.graphSha256, c.zkeySha256, false, 9, 4096),
    'streaming prover, compiled SAGE program with a 9-bit window');
  t.refuses(() => Streaming.fromCompiledSage(program, zeros, c.graphSha256, c.zkeySha256, false), null, `${where}: wrong program pin`);
  t.refuses(() => Streaming.fromCompiledSage(program, programSha256, zeros, c.zkeySha256, false), null, `${where}: wrong source graph pin`);
  t.refuses(() => Streaming.fromCompiledSage(flipped(program, program.length - 1), programSha256, c.graphSha256, c.zkeySha256, false), null,
    `${where}: tampered program`);
  t.refuses(() => Streaming.fromCompiledSage(program.subarray(0, 8), programSha256, c.graphSha256, c.zkeySha256, false), null,
    `${where}: truncated program`);

  // The Cache API adapter: a cold compile, then a warm load from the derived cache.
  const cache = await io.cache();
  const graphUrl = `${globalThis.location?.origin ?? 'https://curvy.invalid'}/__suite/${curve.id}/graph.bin`;
  await cache.put(graphUrl, new Response(c.graph));
  const options = {
    wasm, cache, graphUrl, curve: curve.id, expectedSourceGraphSha256: c.graphSha256, expectedZkeySha256: c.zkeySha256,
  };
  const unpinned = await loadOrCompileStreamingProver(options);
  t.ok(!unpinned.cacheHit && !unpinned.cacheStored && unpinned.programSha256 === programSha256, `${where}: compile without a trusted pin`);
  unpinned.prover.free();
  const cold = await loadOrCompileStreamingProver({ ...options, expectedSageProgramSha256: programSha256 });
  t.ok(!cold.cacheHit && cold.cacheStored && cold.programPinned, `${where}: cold compile`);
  prove(cold.prover, 'streaming prover, cold SAGE cache');
  const warm = await loadOrCompileStreamingProver({ ...options, expectedSageProgramSha256: programSha256 });
  t.ok(warm.cacheHit && warm.programSha256 === programSha256, `${where}: warm load`);
  prove(warm.prover, 'streaming prover, warm SAGE cache');
  await t.refusesAsync(() => loadOrCompileStreamingProver({ ...options, expectedSageProgramSha256: zeros }), /trusted program pin/,
    `${where}: wrong trusted program pin`);
  await deleteCachedSagePrograms(cache, c.graphSha256, false);
}

const SENTINEL = 'PRIVATE_SENTINEL';

/** What a `string` parameter must refuse. */
const wrongStrings = () => [
  ['a number', 1], ['true', true], ['a bigint', 1n], ['null', null], ['undefined', undefined],
  ['an object', { x: '3', y: '11' }], ['an array', ['x']], ['a String object', new String(SENTINEL)],
  ['a symbol', Symbol(SENTINEL)], ['bytes', new Uint8Array(32)],
];

/** What a `number` parameter whose valid value is `valid` must refuse. */
const wrongIntegers = (valid) => [
  ['a string', String(valid)], ['true', true], ['a bigint', BigInt(valid)], ['null', null], ['undefined', undefined],
  ['NaN', Number.NaN], ['Infinity', Infinity], ['a fraction', valid + 0.5], ['a negative', -valid - 1],
  [`2 ** 32 + ${valid}`, 2 ** 32 + valid], ['an object', {}],
];

/**
 * A `string` or `number` parameter takes only that type. Every wrong value of each
 * parameter throws an ordinary `Error` that names the parameter, and the object that
 * refused it still proves: the BLS12-381 classes of the curve's fixture, and with
 * `sparrow` the streaming class of either curve.
 */
async function checkArgumentTypes(run, c) {
  const { wasm, f, t } = run;
  const { curve } = c;
  const refuse = (where, parameter, label, operation) => {
    let thrown;
    try {
      operation()?.free?.();
    } catch (error) {
      thrown = error;
    }
    t.ok(thrown instanceof Error && !(thrown instanceof WebAssembly.RuntimeError), `${where}: ${parameter} as ${label}: ${thrown ?? 'was accepted'}`);
    const message = String(thrown.message);
    t.ok(message.includes(parameter) && !message.includes(SENTINEL), `${where}: ${parameter} as ${label}: "${message}"`);
  };
  const strings = (where, parameter, invoke) => {
    for (const [label, value] of wrongStrings()) refuse(where, parameter, label, () => invoke(value));
  };
  // A circuit input is a string or its UTF-8 bytes.
  const inputs = (where, invoke) => {
    for (const [label, value] of wrongStrings()) {
      if (!(value instanceof Uint8Array)) refuse(where, 'input_json', label, () => invoke(value));
    }
  };
  const integers = (where, parameter, valid, invoke) => {
    for (const [label, value] of wrongIntegers(valid)) refuse(where, parameter, label, () => invoke(value));
  };

  if (curve.id === 'bls12-381') {
    const { graph, plain, resident } = curve.classes;
    const Graph = wasm[graph];
    let where = `${curve.label} witness graph`;
    strings(where, 'expected_graph_sha256', (value) => new Graph(c.graph, value, false));
    const witnessGraph = new Graph(c.graph, c.graphSha256, false);
    try {
      inputs(where, (value) => witnessGraph.calculate(value));
      inputs(where, (value) => witnessGraph.calculatePacked(value));
      t.same(JSON.parse(witnessGraph.calculate(c.input)), c.assignmentStrings, `${where}: assignment after refusals`);
    } finally { witnessGraph.free(); }

    where = `${curve.label} prover`;
    strings(where, 'expected_sha256', (value) => new wasm[plain](c.zkey, value));
    const prover = new wasm[plain](c.zkey, c.zkeySha256);
    try {
      t.same(JSON.parse(prover.prove(c.wtns)).publicSignals, c.publicSignals, `${where}: proof after refusals`);
    } finally { prover.free(); }

    where = `${curve.label} resident prover`;
    strings(where, 'expected_zkey_sha256', (value) => new wasm[resident](c.zkey, value, c.graph, c.graphSha256));
    strings(where, 'expected_graph_sha256', (value) => new wasm[resident](c.zkey, c.zkeySha256, c.graph, value));
    const loaded = new wasm[resident](c.zkey, c.zkeySha256, c.graph, c.graphSha256);
    try {
      inputs(where, (value) => loaded.prove(value));
      record(run, c, 'resident prover after refused arguments', loaded.prove(c.input));
    } finally { loaded.free(); }
  }

  if (!f.sparrow) return;
  const Streaming = wasm[curve.classes.streaming];
  const where = `${curve.label} streaming prover`;
  const [window, chunk] = [13, 65536];
  strings(where, 'expected_graph_sha256', (value) => new Streaming(c.graph, value, c.zkeySha256, false));
  strings(where, 'expected_zkey_sha256', (value) => new Streaming(c.graph, c.graphSha256, value, false));
  strings(where, 'expected_graph_sha256', (value) => Streaming.fromSignetWithConfig(c.graph, value, c.zkeySha256, false, window, chunk));
  strings(where, 'expected_zkey_sha256', (value) => Streaming.fromSignetWithConfig(c.graph, c.graphSha256, value, false, window, chunk));
  integers(where, 'window_bits', window, (value) => Streaming.fromSignetWithConfig(c.graph, c.graphSha256, c.zkeySha256, false, value, chunk));
  integers(where, 'msm_chunk_points', chunk, (value) => Streaming.fromSignetWithConfig(c.graph, c.graphSha256, c.zkeySha256, false, window, value));
  const prover = new Streaming(c.graph, c.graphSha256, c.zkeySha256, false);
  try {
    const program = prover.compiledSageProgram();
    const programSha256 = await sha256Hex(program);
    const compiled = (...pins) => Streaming.fromCompiledSage(program, ...pins, false);
    const compiledWith = (...rest) => Streaming.fromCompiledSageWithConfig(program, programSha256, c.graphSha256, c.zkeySha256, false, ...rest);
    strings(where, 'expected_program_sha256', (value) => compiled(value, c.graphSha256, c.zkeySha256));
    strings(where, 'expected_source_graph_sha256', (value) => compiled(programSha256, value, c.zkeySha256));
    strings(where, 'expected_zkey_sha256', (value) => compiled(programSha256, c.graphSha256, value));
    strings(where, 'expected_program_sha256', (value) => Streaming.fromCompiledSageWithConfig(program, value, c.graphSha256, c.zkeySha256, false, window, chunk));
    integers(where, 'window_bits', window, (value) => compiledWith(value, chunk));
    integers(where, 'msm_chunk_points', chunk, (value) => compiledWith(window, value));
    inputs(where, (value) => prover.beginProof(value));
    inputs(where, (value) => prover.beginOneShotProof(value));
    inputs(where, (value) => prover.beginOneShotManifestProof(value, c.manifest, c.manifestSha256));
    strings(where, 'expected_manifest_sha256', (value) => prover.beginOneShotManifestProof(c.input, c.manifest, value));
    t.ok(!prover.proofActive && !prover.graphReleased, `${where}: a refused begin changes nothing`);
    for (let at = 0; at < c.zkey.length; at += 4096) prover.authenticateZkeyChunk(c.zkey.subarray(at, at + 4096));
    prover.finishZkeyAuthentication();
    prover.beginProof(c.input);
    record(run, c, 'streaming prover after refused arguments', frameByHand(prover, c.zkey, 4096));
  } finally { prover.free(); }
}

/** Each curve's classes refuse the other curve's artifacts. */
async function checkCrossCurve({ wasm, f, t }, cases) {
  for (const [id, other] of [['bn254', 'bls12-381'], ['bls12-381', 'bn254']]) {
    const [a, b] = [cases[id], cases[other]];
    const where = `${a.curve.label} classes with ${b.curve.label} artifacts`;
    const { graph, plain, resident, streaming } = a.curve.classes;
    t.refuses(() => new wasm[graph](b.graph, b.graphSha256, false), null, `${where}: graph`);
    t.refuses(() => new wasm[plain](b.zkey, b.zkeySha256), null, `${where}: zkey`);
    t.refuses(() => new wasm[resident](b.zkey, b.zkeySha256, a.graph, a.graphSha256), null, `${where}: resident zkey`);
    t.refuses(() => new wasm[resident](a.zkey, a.zkeySha256, b.graph, b.graphSha256), null, `${where}: resident graph`);
    if (f.compactZkey) {
      t.refuses(() => new wasm[resident](b.compact, b.compactSha256, a.graph, a.graphSha256), null, `${where}: compact zkey`);
    }
    const prover = new wasm[plain](a.zkey, a.zkeySha256);
    try {
      t.refuses(() => prover.prove(b.wtns), null, `${where}: witness`);
    } finally { prover.free(); }

    if (!f.sparrow) continue;
    t.refuses(() => new wasm[streaming](b.graph, b.graphSha256, a.zkeySha256, false), null, `${where}: streaming graph`);
    // The other curve's zkey, under its own pin, reaches the builder and fails at its header.
    const mismatched = new wasm[streaming](a.graph, a.graphSha256, b.zkeySha256, false);
    try {
      mismatched.authenticateZkeyChunk(b.zkey);
      mismatched.finishZkeyAuthentication();
      mismatched.beginProof(a.input);
      t.refuses(() => frameByHand(mismatched, b.zkey, 4096), null, `${where}: streaming zkey`);
      mismatched.abortProof();
    } finally { mismatched.free(); }
  }
}
