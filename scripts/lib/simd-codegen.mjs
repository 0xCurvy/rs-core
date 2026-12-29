#!/usr/bin/env node
// Codegen guard for the opt-in WASM SIMD kernels (curvy-prover
// `wasm-simd-msm`, `wasm-simd-fft`).
//
//   scripts/check.sh simd-codegen [--expect msm,fft[,bls12-381]] [MODULE.wasm ...]
//
// --expect names what the build contains (default msm,fft): `msm` and `fft`
// select the kernel sets to check, and `bls12-381` adds BLS12-381's kernels
// to each selected set (BN254's are always checked). `bls12-381` alone, or an
// empty list, is refused. A module whose selected sets carry BLS12-381
// kernels is refused without `bls12-381`, so no kernel goes unchecked.
//
// MODULE defaults to the cargo output of the last WASM build,
// ${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/curvy_prover.wasm,
// which still has its `name` section (wasm-opt drops it from the packaged
// module; wasm-bindgen and wasm-opt do not change instruction selection).
// Needs `wasm-tools` on PATH or in $WASM_TOOLS (CI pins 1.260.0).
//
// Why: each Montgomery product of the 4-lane kernels (gen_u29.rs `mul4`,
// `sqr4`) is meant to be one `i64x2.extmul_{low,high}_i32x4_u` pair, which
// V8 lowers to UMULL/UMULL2 on arm64 and PMULUDQ on x64. core::arch's
// extmul is a generic `mul(zext, zext)`, so when LLVM can see an operand as a
// 64-bit constant or splat it emits `i64x2.mul` instead, which neither ISA
// has: V8 emulates it with several multiplies and shuffles, about 2x slower
// for the MSM kernel on arm64, and self-tests still pass because the result
// is identical.
//
// Rules, per function of the demangled module, for the MSM (`msm_simd::`)
// and FFT (`simd_fft::`) namespaces alike:
// - a function that contains extmul has zero `i64x2.mul`;
// - no function has FULLY_CONVERTED (81) or more `i64x2.mul`: a kernel copy
//   whose extmuls all became `i64x2.mul` has far more than that and no
//   extmul left to trip the first rule;
// - every field of the selected sets has its kernels, counted per field. The
//   kernels are `#[inline(never)]` monomorphizations whose names carry the
//   field's type (`Bn254Fq`, `Bls12381Fq`, `Bn254Fr`, `Bls12381Fr`). For n
//   limbs the field needs one function naming its type with at least 4 n^2
//   extmul (`mul4`: 2 n^2 products, each a low and a high extmul) and, for
//   the MSM fields, another with at least 3 n^2 + n (`sqr4`). A kernel is
//   found by that size and the type in the name, not by the name of the
//   function itself, so identical functions merged into one, or renamed,
//   still count once, and one field's kernels never stand in for another's.
//   - MSM, BN254 Fq (9 limbs): 324 and 252. G1 and G2 share the `mul4`:
//     Fq2 products run in its lanes.
//   - MSM, BLS12-381 Fq (14 limbs): 784 and 602.
//   - FFT, BN254 Fr and BLS12-381 Fr (9 limbs each): 324 (`ntt::mul4`). Its
//     twiddle and scale operands are splats, which become 648-810 emulated
//     `i64x2.mul` if `mul4` is inlined into the NTT.
// Scalar code may still contain a few SLP-vectorized `i64x2.mul` (two scalar
// Montgomery steps fused); they are reported, not failed.
// Development-only self-test code (`self_test` modules, `wasm-simd-selftest`)
// is skipped: its scalar arithmetic on constants is freely SLP-vectorized.
import { execFileSync } from 'node:child_process';
import { existsSync, unlinkSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const FULLY_CONVERTED = 81;

// Extmul in one copy of a kernel over n limbs.
const KERNELS = {
  mul4: n => 4 * n * n,
  sqr4: n => 3 * n * n + n,
};

// The kernel sets and the fields whose kernels each carries.
export const SETS = {
  msm: {
    label: 'MSM',
    prefix: 'msm_simd::',
    fields: [
      {label: 'BN254 Fq', type: 'Bn254Fq', limbs: 9, kernels: ['mul4', 'sqr4']},
      {label: 'BLS12-381 Fq', type: 'Bls12381Fq', limbs: 14, kernels: ['mul4', 'sqr4'], bls: true},
    ],
  },
  fft: {
    label: 'FFT',
    prefix: 'simd_fft::',
    fields: [
      {label: 'BN254 Fr', type: 'Bn254Fr', limbs: 9, kernels: ['mul4']},
      {label: 'BLS12-381 Fr', type: 'Bls12381Fr', limbs: 9, kernels: ['mul4'], bls: true},
    ],
  },
};

/** `--expect` list to `{sets: ['msm', ...], bls}`; throws on a list the guard cannot honour. */
export function parseExpect(kinds) {
  for (const kind of kinds) {
    if (!(kind in SETS) && kind !== 'bls12-381') throw new Error(`unknown --expect ${kind} (use msm, fft, bls12-381)`);
  }
  const sets = Object.keys(SETS).filter(kind => kinds.includes(kind));
  if (!sets.length) throw new Error('--expect needs msm and/or fft; bls12-381 only adds its kernels to those sets');
  return {sets, bls: kinds.includes('bls12-381')};
}

/** The functions of `wasm-tools print` text: name, whether it has one, extmul and `i64x2.mul` counts. */
export function parsePrint(text) {
  const result = [];
  let current = null;
  for (const line of text.split('\n')) {
    if (line.startsWith('  (func ')) {
      // `(func $name` or `(func $"name with spaces"`; unnamed: `(func (;12;)`.
      const match = /^ {2}\(func (?:\$"((?:[^"\\]|\\.)*)"|\$(\S+)|(\(;\d+;\)))/.exec(line);
      current = {name: match[1] ?? match[2] ?? match[3], named: !match[3], extmul: 0, i64x2mul: 0};
      result.push(current);
    } else if (current) {
      if (line.includes('i64x2.extmul_')) current.extmul++;
      else if (/\bi64x2\.mul\b/.test(line)) current.i64x2mul++;
    }
  }
  return result;
}

/**
 * Checks the functions of one module against `expect` (see `parseExpect`).
 * Returns `{lines, errors, notices}`: the report, the failures and the
 * non-failing findings.
 */
export function checkModule(all, expect) {
  const lines = [], errors = [], notices = [];
  const show = list => list.filter(f => f.extmul || f.i64x2mul)
    .map(f => `    extmul ${String(f.extmul).padStart(4)}  i64x2.mul ${String(f.i64x2mul).padStart(4)}  ${f.name.slice(0, 140)}`).join('\n');

  for (const kind of expect.sets) {
    const set = SETS[kind];
    const list = all.filter(f => f.name.includes(set.prefix) && !f.name.includes('self_test'));
    lines.push(`  ${set.label} (${set.prefix}): extmul ${list.reduce((n, f) => n + f.extmul, 0)}\n${show(list)}`);

    for (const field of set.fields) {
      const copies = list.filter(f => f.name.includes(field.type)).map(f => f.extmul).sort((a, b) => b - a);
      if (field.bls && !expect.bls) {
        if (copies.some(extmul => extmul)) errors.push(`${set.label}: the module has ${field.label} kernels (${field.type}); run with --expect including bls12-381 so they are checked`);
        continue;
      }
      // Each kernel, largest first, takes the smallest unclaimed function that holds it.
      const needs = field.kernels.map(name => ({name, extmul: KERNELS[name](field.limbs)})).sort((a, b) => b.extmul - a.extmul);
      const largest = copies.slice(0, needs.length + 1).join(', ');
      lines.push(`    ${field.label}: ${needs.map(k => `${k.name} >= ${k.extmul}`).join(', ')}; largest functions naming ${field.type}: [${largest}]`);
      const unclaimed = [...copies].reverse();
      for (const need of needs) {
        const at = unclaimed.findIndex(extmul => extmul >= need.extmul);
        if (at < 0) errors.push(`${set.label} ${field.label}: no ${need.name} kernel (a function naming ${field.type} with at least ${need.extmul} i64x2.extmul); largest are [${largest}]: products were lost or turned into i64x2.mul`);
        else unclaimed.splice(at, 1);
      }
    }

    for (const f of list) {
      if (f.extmul && f.i64x2mul) errors.push(`${f.name}: ${f.i64x2mul} i64x2.mul next to ${f.extmul} extmul: a SIMD kernel product lost its extmul`);
      else if (f.i64x2mul >= FULLY_CONVERTED) errors.push(`${f.name}: ${f.i64x2mul} i64x2.mul and no extmul: a SIMD kernel copy emitted with emulated 64-bit multiplies (or unusually heavy SLP vectorization of scalar code; inspect it)`);
      else if (f.i64x2mul) notices.push(`${f.name}: ${f.i64x2mul} i64x2.mul in scalar code (SLP-vectorized), below the ${FULLY_CONVERTED} kernel threshold`);
    }
  }
  return {lines, errors, notices};
}

const annotate = (level, message) => console.log(process.env.GITHUB_ACTIONS ? `::${level}::${message}` : `${level}: ${message}`);

function functions(module, wasmTools) {
  const demangled = `${module}.demangled-${process.pid}.wasm`;
  try {
    execFileSync(wasmTools, ['demangle', module, '-o', demangled]);
    return parsePrint(execFileSync(wasmTools, ['print', demangled], {maxBuffer: 1 << 30, encoding: 'utf8'}));
  } finally {
    if (existsSync(demangled)) unlinkSync(demangled);
  }
}

function main(args) {
  let kinds = ['msm', 'fft'];
  const modules = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--expect') kinds = (args[++i] ?? '').split(',').filter(Boolean);
    else modules.push(args[i]);
  }
  let expect;
  try {
    expect = parseExpect(kinds);
  } catch (error) {
    annotate('error', error.message);
    return 1;
  }
  if (!modules.length) modules.push(resolve(process.env.CARGO_TARGET_DIR || 'target', 'wasm32-unknown-unknown/release/curvy_prover.wasm'));
  const wasmTools = process.env.WASM_TOOLS || 'wasm-tools';

  let failed = false;
  for (const module of modules) {
    if (!existsSync(module)) {
      annotate('error', `${module} does not exist; build with scripts/build.sh wasm-* --simd first`);
      return 1;
    }
    const all = functions(module, wasmTools);
    const named = all.filter(f => f.named).length;
    console.log(`${module}: ${all.length} functions, ${named} named, extmul ${all.reduce((n, f) => n + f.extmul, 0)}, i64x2.mul ${all.reduce((n, f) => n + f.i64x2mul, 0)}`);
    if (named < all.length / 2) {
      annotate('error', `${module} has no usable name section; check the cargo output, not the wasm-opt'd package`);
      failed = true;
      continue;
    }
    const {lines, errors, notices} = checkModule(all, expect);
    for (const line of lines) console.log(line);
    for (const notice of notices) annotate('notice', notice);
    for (const error of errors) annotate('error', error);
    if (errors.length) failed = true;
  }
  if (failed) return 1;
  console.log('SIMD codegen guard passed');
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2));
}
