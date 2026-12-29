import assert from 'node:assert/strict';
import test from 'node:test';
import { checkModule, parseExpect, parsePrint } from './simd-codegen.mjs';

const fn = (name, extmul = 0, i64x2mul = 0) => ({name, named: true, extmul, i64x2mul});
const msm = (path, type, limbs) => `curvy_prover::msm_simd::${path}::<${limbs}, curvy_prover::msm_simd::x::${type}>`;
const fft = type => `curvy_prover::simd_fft::ntt::mul4::<curvy_prover::simd_fft::x::${type}>`;

const bn254 = [
  fn(msm('lanes::mul4_call', 'Bn254Fq', 9), 324),
  fn(msm('lanes::sqr4_call', 'Bn254Fq', 9), 252),
  fn(fft('Bn254Fr'), 324),
];
const bls = [
  fn(msm('lanes::mul4_call', 'Bls12381Fq', 14), 784),
  fn(msm('lanes::sqr4_call', 'Bls12381Fq', 14), 602),
  fn(fft('Bls12381Fr'), 324),
];
const scalar = [fn('curvy_prover::msm_simd::kernel::Aff::from_ark', 0, 3), fn('(;12;)')];
const errorsOf = (functions, expect) => checkModule(functions, parseExpect(expect)).errors;

test('--expect: kernel sets and bls12-381', () => {
  assert.deepEqual(parseExpect(['msm', 'fft']), {sets: ['msm', 'fft'], bls: false});
  assert.deepEqual(parseExpect(['bls12-381', 'fft']), {sets: ['fft'], bls: true});
  assert.throws(() => parseExpect(['bls12-381']), /needs msm and\/or fft/);
  assert.throws(() => parseExpect([]), /needs msm and\/or fft/);
  assert.throws(() => parseExpect(['msm', 'sparrow']), /unknown --expect sparrow/);
});

test('parsePrint counts extmul and i64x2.mul per function', () => {
  const text = [
    '(module',
    '  (func $"curvy_prover::msm_simd::lanes::mul4_call::<9, X>" (;7;) (type 3)',
    '    i64x2.extmul_low_i32x4_u',
    '    i64x2.extmul_high_i32x4_u',
    '    i64x2.add',
    '  )',
    '  (func $plain (;8;) (type 1)',
    '    i64x2.mul',
    '    i64x2.mul',
    '  )',
    '  (func (;9;) (type 1)',
    '    i64x2.extmul_low_i32x4_s',
    '  )',
    ')',
  ].join('\n');
  assert.deepEqual(parsePrint(text), [
    {name: 'curvy_prover::msm_simd::lanes::mul4_call::<9, X>', named: true, extmul: 2, i64x2mul: 0},
    {name: 'plain', named: true, extmul: 0, i64x2mul: 2},
    {name: '(;9;)', named: false, extmul: 1, i64x2mul: 0},
  ]);
});

test('a BN254 module and a BN254 plus BLS12-381 module pass', () => {
  assert.deepEqual(errorsOf([...bn254, ...scalar], ['msm', 'fft']), []);
  assert.deepEqual(errorsOf([...bn254, ...bls, ...scalar], ['msm', 'fft', 'bls12-381']), []);
  assert.deepEqual(errorsOf([...bn254, ...bls], ['msm', 'bls12-381']), []);
});

test('kernels are found by size and field type, not by function name', () => {
  const renamed = [
    fn(msm('fq2::mul4', 'Bn254Fq', 9), 324),
    fn(msm('anything::else', 'Bn254Fq', 9), 252),
    fn(fft('Bn254Fr'), 324),
  ];
  assert.deepEqual(errorsOf(renamed, ['msm', 'fft']), []);
});

test('a lost BN254 kernel is not covered by the BLS12-381 kernels', () => {
  const noBn254Mul = [fn(msm('lanes::sqr4_call', 'Bn254Fq', 9), 252), fn(fft('Bn254Fr'), 324), ...bls];
  const mul = errorsOf(noBn254Mul, ['msm', 'fft', 'bls12-381']);
  assert.equal(mul.length, 1);
  assert.match(mul[0], /MSM BN254 Fq: no mul4 kernel/);

  const noBn254Sqr = [fn(msm('lanes::mul4_call', 'Bn254Fq', 9), 324), fn(fft('Bn254Fr'), 324), ...bls];
  const sqr = errorsOf(noBn254Sqr, ['msm', 'fft', 'bls12-381']);
  assert.equal(sqr.length, 1);
  assert.match(sqr[0], /MSM BN254 Fq: no sqr4 kernel/);

  const noBlsFft = [...bn254, ...bls.slice(0, 2)];
  assert.match(errorsOf(noBlsFft, ['msm', 'fft', 'bls12-381']).join('\n'), /FFT BLS12-381 Fr: no mul4 kernel/);
  assert.match(errorsOf(bn254, ['msm', 'fft', 'bls12-381']).join('\n'), /MSM BLS12-381 Fq: no mul4 kernel/);
});

test('a module with BLS12-381 kernels needs bls12-381 in --expect', () => {
  const errors = errorsOf([...bn254, ...bls], ['msm', 'fft']);
  assert.equal(errors.length, 2);
  assert.match(errors[0], /MSM: the module has BLS12-381 Fq kernels/);
  assert.match(errors[1], /FFT: the module has BLS12-381 Fr kernels/);
});

test('emulated i64x2.mul fails, scalar SLP stays a notice', () => {
  const mixed = [fn(msm('lanes::mul4_call', 'Bn254Fq', 9), 324, 2), bn254[1], bn254[2]];
  assert.match(errorsOf(mixed, ['msm', 'fft']).join('\n'), /2 i64x2.mul next to 324 extmul/);

  const converted = [fn(msm('lanes::mul4_call', 'Bn254Fq', 9), 0, 324), bn254[1], bn254[2]];
  const errors = errorsOf(converted, ['msm', 'fft']);
  assert.match(errors.join('\n'), /324 i64x2.mul and no extmul/);
  assert.match(errors.join('\n'), /MSM BN254 Fq: no mul4 kernel/);

  const {errors: none, notices} = checkModule([...bn254, ...scalar], parseExpect(['msm', 'fft']));
  assert.deepEqual(none, []);
  assert.equal(notices.length, 1);
});

test('self-test code is skipped', () => {
  const selfTest = fn('curvy_prover::msm_simd::self_test::run::<Bn254Fq>', 0, 500);
  assert.deepEqual(errorsOf([...bn254, selfTest], ['msm', 'fft']), []);
});
