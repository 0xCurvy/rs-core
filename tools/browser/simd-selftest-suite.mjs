// The SIMD self-test suite, shared by scripts/lib/simd-selftest.mjs (Node) and
// simd-selftest.html (browsers). `wasm` is an initialized curvy-prover module
// built with `--simd-selftest` (curvy-prover `wasm-simd-selftest`), for BN254
// and, when built with `--bls12-381`, BLS12-381: every self-test, stress call
// and bench covers each curve the build reports in simdSelfTestCurves.
//
// 1. Fixed suite: simdMsmSelfTest, simdSparrowSelfTest and simdFftSelfTest,
//    each with `seeds` consecutive seeds from `seed`.
// 2. Stress (stressSeconds > 0): randomized differential rounds against
//    arkworks (simdFieldStress, simdMsmStress, simdFftStress) with
//    consecutive seeds from `stressSeed`, rotating kinds until the time budget
//    runs out. Every failure names the call that reproduces it.
// 3. Bench (benchRounds > 0): SimdMsmBench for G1 and G2 of each curve, SIMD
//    kernel and arkworks batch-affine path timed alternately (ABBA) on one
//    input in one process; fails when the median per-round speedup is below
//    minSpeedup (BN254) or minSpeedupBls (BLS12-381). SimdFftBench times the
//    SIMD witness-map step against ark-poly the same way; it is reported, and
//    fails below minFftSpeedup (0: report only).
//
// A failing self-test can trap (a Rust panic aborts), which may leave the
// module unusable, so the suite stops at the first failure.

export const defaults = {
  // Kinds the build must provide: msm, sparrow and fft self-tests, and
  // `bls12-381` (the build covers BLS12-381 as well as BN254).
  expect: ['msm', 'sparrow', 'fft'],
  seed: 1,
  seeds: 3,
  msmSize: 64,
  sparrowSize: 32,
  fftMinLog: 3,
  fftMaxLog: 12,
  stressSeconds: 0,
  stressSeed: null,
  stressMsmSize: 512,
  stressFftMaxLog: 14,
  stressFieldRounds: 50,
  benchRounds: 5,
  benchLog: 12,
  minSpeedup: 1.4,
  minSpeedupBls: 1.3,
  fftBenchLog: 14,
  minFftSpeedup: 0,
};

const exportsFor = {
  msm: ['simdMsmSelfTest', 'simdFieldStress', 'simdMsmStress', 'SimdMsmBench'],
  sparrow: ['simdSparrowSelfTest'],
  fft: ['simdFftSelfTest', 'simdFftStress'],
  'bls12-381': ['simdSelfTestCurves'],
};

// SimdMsmBench's curve numbers (G1, G2) and SimdFftBench's, per curve.
const benches = {
  bn254: {msm: [[1, 'G1'], [2, 'G2']], fft: 1, gate: 'minSpeedup'},
  'bls12-381': {msm: [[3, 'G1'], [4, 'G2']], fft: 2, gate: 'minSpeedupBls'},
};

// Let the page repaint and the driver poll between long synchronous calls.
const yieldNow = () => new Promise(resolve => setTimeout(resolve, 0));
const now = () => performance.now();
const median = values => {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
};

/// One call by name, as the repro command names it.
export const calls = {
  msm: (wasm, seed, arg) => wasm.simdMsmSelfTest(arg, seed),
  sparrow: (wasm, seed, arg) => wasm.simdSparrowSelfTest(arg, seed),
  fft: (wasm, seed, arg) => wasm.simdFftSelfTest(3, arg, seed),
  'field-stress': (wasm, seed, arg) => wasm.simdFieldStress(seed, arg),
  'msm-stress': (wasm, seed, arg) => wasm.simdMsmStress(seed, arg),
  'fft-stress': (wasm, seed, arg) => wasm.simdFftStress(seed, arg),
};

export async function runSuite(wasm, options = {}, log = () => {}) {
  const o = {...defaults, ...options};
  const report = {passed: false, options: o, available: [], tests: [], stress: null, bench: []};
  const curves = wasm.simdSelfTestCurves?.() ?? ['bn254'];
  const available = Object.keys(exportsFor).filter(kind => exportsFor[kind].every(name => name in wasm)
    && (kind !== 'bls12-381' || curves.includes(kind)));
  report.available = available;
  report.curves = curves;
  let current = null;
  try {
    wasm.simdSelfTestInit?.();
    const missing = o.expect.filter(kind => !available.includes(kind));
    if (missing.length) throw new Error(`build lacks the ${missing.join(', ')} self-tests (exports ${missing.flatMap(k => exportsFor[k]).join(', ')}); build with --simd --sparrow --simd-selftest, and --bls12-381 for BLS12-381`);
    if (!available.length) throw new Error('no SIMD self-test exports; build with --simd-selftest');

    // 1. Fixed suite.
    const fixed = [
      ['msm', o.msmSize, 'simdMsmSelfTest'],
      ['sparrow', o.sparrowSize, 'simdSparrowSelfTest'],
      ['fft', o.fftMaxLog, 'simdFftSelfTest'],
    ].filter(([kind]) => available.includes(kind));
    for (const [kind, arg, name] of fixed) {
      for (let i = 0; i < o.seeds; i++) {
        const seed = (o.seed + i) >>> 0;
        current = {kind, seed, arg};
        await yieldNow();
        const started = now();
        const compared = kind === 'fft' ? wasm.simdFftSelfTest(o.fftMinLog, arg, seed) : calls[kind](wasm, seed, arg);
        const ms = now() - started;
        report.tests.push({name, seed, arg, compared, ms});
        log(`${name}(seed ${seed}, ${kind === 'fft' ? `2^${o.fftMinLog}..2^${arg}` : `size ${arg}`}): ${compared} compared in ${ms.toFixed(0)} ms`);
      }
    }

    // 2. Stress.
    if (o.stressSeconds > 0) {
      const kinds = [
        ['field-stress', o.stressFieldRounds, 'msm'],
        ['msm-stress', o.stressMsmSize, 'msm'],
        ['fft-stress', o.stressFftMaxLog, 'fft'],
      ].filter(([, , needs]) => available.includes(needs));
      const start = o.stressSeed ?? (Math.random() * 2 ** 32) >>> 0;
      const stress = {seconds: o.stressSeconds, startSeed: start, rounds: 0, byKind: {}};
      report.stress = stress;
      log(`stress: ${o.stressSeconds} s from seed ${start} (${kinds.map(([k]) => k).join(', ')})`);
      const deadline = now() + o.stressSeconds * 1000;
      for (let i = 0; now() < deadline; i++) {
        const [kind, arg] = kinds[i % kinds.length];
        const seed = (start + Math.floor(i / kinds.length)) >>> 0;
        current = {kind, seed, arg};
        if (i % 16 === 0) await yieldNow();
        const compared = calls[kind](wasm, seed, arg);
        const entry = stress.byKind[kind] ??= {rounds: 0, compared: 0};
        entry.rounds++;
        entry.compared += compared;
        stress.rounds++;
      }
      stress.lastSeed = (start + Math.floor((stress.rounds - 1) / kinds.length)) >>> 0;
      log(`stress: ${stress.rounds} rounds, seeds ${start}..${stress.lastSeed}: ${JSON.stringify(stress.byKind)}`);
    }

    // 3. Bench.
    if (o.benchRounds > 0) {
      const time = f => { const started = now(); f(); return now() - started; };
      // ABBA: neither path always runs first.
      const alternate = async (a, b, rounds) => {
        const first = [], second = [];
        a(); b(); // warm-up
        for (let round = 0; round < rounds; round++) {
          if (round % 2) { first.push(time(a)); second.push(time(b)); }
          else { second.push(time(b)); first.push(time(a)); }
          await yieldNow();
        }
        return {first, second, ratios: first.map((f, i) => second[i] / f)};
      };
      for (const curve of curves) {
        const spec = benches[curve];
        if (!spec) continue;
        const gate = o[spec.gate];
        for (const [number, group] of available.includes('msm') ? spec.msm : []) {
          current = {kind: 'bench', curve, group};
          await yieldNow();
          const bench = new wasm.SimdMsmBench(number, o.benchLog, 0x5eed);
          try {
            bench.check();
            const {first: simd, second: ark, ratios} = await alternate(() => bench.simd(), () => bench.ark(), o.benchRounds);
            const result = {curve, group, points: 2 ** o.benchLog, width: bench.width, simdMs: median(simd), arkMs: median(ark),
              speedup: median(ratios), minSpeedup: gate, roundSpeedups: ratios.map(r => +r.toFixed(3))};
            report.bench.push(result);
            log(`bench ${curve} ${group} 2^${o.benchLog} w=${bench.width}: SIMD ${result.simdMs.toFixed(1)} ms, arkworks ${result.arkMs.toFixed(1)} ms, speedup ${result.speedup.toFixed(2)}x (gate ${gate}x)`);
            if (result.speedup < gate) throw new Error(`SIMD MSM ${curve} ${group} speedup ${result.speedup.toFixed(2)}x is below ${gate}x (codegen regression? see scripts/check.sh simd-codegen)`);
          } finally { bench.free(); }
        }
        if (available.includes('fft') && 'SimdFftBench' in wasm) {
          current = {kind: 'bench', curve, group: 'fft'};
          await yieldNow();
          const bench = new wasm.SimdFftBench(spec.fft, o.fftBenchLog, 0x5eed);
          try {
            bench.check();
            const {first: simd, second: ark, ratios} = await alternate(() => bench.simd(), () => bench.ark(), o.benchRounds);
            const result = {curve, group: 'fft', points: 2 ** o.fftBenchLog, simdMs: median(simd), arkMs: median(ark),
              speedup: median(ratios), minSpeedup: o.minFftSpeedup, roundSpeedups: ratios.map(r => +r.toFixed(3))};
            report.bench.push(result);
            log(`bench ${curve} fft 2^${o.fftBenchLog}: SIMD ${result.simdMs.toFixed(1)} ms, ark-poly ${result.arkMs.toFixed(1)} ms, speedup ${result.speedup.toFixed(2)}x (gate ${o.minFftSpeedup}x)`);
            if (result.speedup < o.minFftSpeedup) throw new Error(`SIMD FFT ${curve} speedup ${result.speedup.toFixed(2)}x is below ${o.minFftSpeedup}x`);
          } finally { bench.free(); }
        }
      }
    }
    report.passed = true;
  } catch (error) {
    report.error = String(error?.message ?? error);
    // A failed Rust assertion traps ("unreachable"); its message was kept.
    try { const panic = wasm.simdSelfTestPanic?.(); if (panic) report.error += `: ${panic}`; } catch {}
    report.failed = current;
    if (current && current.kind in calls) report.repro = `--repro ${current.kind}:${current.seed}:${current.arg}`;
  }
  return report;
}
