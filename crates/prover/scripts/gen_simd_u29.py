#!/usr/bin/env python3
"""Generate the fully unrolled unsaturated 29-bit-limb Montgomery kernels of
the opt-in WASM SIMD features (curvy-prover `wasm-simd-msm` and
`wasm-simd-fft`).

One preset per field, each naming its modulus, limb count, the Rust module
holding its limb constants, the output file and the functions emitted:

    fq      BN254 base field, 9 limbs, the MSM kernel      -> src/msm_simd/gen_u29.rs
    fr      BN254 scalar field, 9 limbs, the FFT           -> src/simd_fft/gen_u29.rs
    bls_fq  BLS12-381 base field, 14 limbs, the MSM kernel -> src/msm_simd/gen_u29_bls.rs
    bls_fr  BLS12-381 scalar field, 9 limbs, the FFT       -> src/simd_fft/gen_u29_bls.rs

Usage, from anywhere in the repository:

    python3 crates/prover/scripts/gen_simd_u29.py                     # rewrite all
    python3 crates/prover/scripts/gen_simd_u29.py --check             # CI: no diff
    python3 crates/prover/scripts/gen_simd_u29.py --field fr          # one preset
    python3 crates/prover/scripts/gen_simd_u29.py --constants bls_fq  # limb constants as Rust

Columns are named by absolute index (c0..c{2n-1}), so the operand-scanning "shift
down one limb" of the loop form becomes plain variable renaming: no array
stays in memory and nothing moves. The emitted code names the modulus only
symbolically (`P`, `MU` from the constants module); the generator derives the
limb constants from the preset's modulus and checks that module against them,
so a wrong constant fails here rather than in a differential test. The
generator also checks the preset's limb count against the bounds the kernels
rely on (R = 2^(n*29) above 4p, and every u64 column below 2^64). The
`wasm-simd-selftest` build checks the kernels against arkworks.
"""

import argparse
import difflib
import pathlib
import re
import sys

W = 29
CRATE = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = "crates/prover/scripts/gen_simd_u29.py"

FIELDS = {
    "fq": {
        "title": "BN254 base field Fq",
        "modulus": 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47,
        "limbs": 9,
        "ark_bits": 256,
        "constants": "crate::msm_simd::bn254",
        "constants_file": "src/msm_simd/bn254.rs",
        "output": "src/msm_simd/gen_u29.rs",
        "functions": ("mont_mul", "mont_sqr", "mul4", "sqr4"),
    },
    "fr": {
        "title": "BN254 scalar field Fr",
        "modulus": 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001,
        "limbs": 9,
        "ark_bits": 256,
        "constants": "super::bn254",
        "constants_file": "src/simd_fft/bn254.rs",
        "output": "src/simd_fft/gen_u29.rs",
        "functions": ("mont_mul", "mul4"),
    },
    "bls_fq": {
        "title": "BLS12-381 base field Fq",
        "modulus": 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB,
        "limbs": 14,
        "ark_bits": 384,
        "constants": "crate::msm_simd::bls12_381",
        "constants_file": "src/msm_simd/bls12_381.rs",
        "output": "src/msm_simd/gen_u29_bls.rs",
        "functions": ("mont_mul", "mont_sqr", "mul4", "sqr4"),
        # Call sites of the 14-limb scalar products are many and cold (the
        # 4-lane kernels carry the work); inlining each would multiply the
        # module's size.
        "scalar_inline": "never",
    },
    "bls_fr": {
        "title": "BLS12-381 scalar field Fr",
        "modulus": 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001,
        "limbs": 9,
        "ark_bits": 256,
        "constants": "super::bls12_381",
        "constants_file": "src/simd_fft/bls12_381.rs",
        "output": "src/simd_fft/gen_u29_bls.rs",
        "functions": ("mont_mul", "mul4"),
    },
}


class Emitter:
    def __init__(self, simd):
        self.simd = simd
        self.lines = []
        self.defined = set()

    def emit(self, line):
        self.lines.append(line)

    def acc(self, name, expr):
        """name += expr (declaring name on first use)."""
        if self.simd:
            for h in ("lo", "hi"):
                var = f"{name}{h}"
                e = expr(h)
                if var in self.defined:
                    self.emit(f"{var} = u64x2_add({var}, {e});")
                else:
                    self.emit(f"let mut {var} = {e};")
                    self.defined.add(var)
        else:
            if name in self.defined:
                self.emit(f"{name} += {expr};")
            else:
                self.emit(f"let mut {name} = {expr};")
                self.defined.add(name)


def extmul(h, x, y):
    return f"u64x2_extmul_{'low' if h == 'lo' else 'high'}_u32x4({x}, {y})"


def top_columns(n):
    """The n result columns c{n}..c{2n-1}; the last one is always empty."""
    return [f"c{n + k}" if n + k <= 2 * n - 2 else None for k in range(n)]


def scalar_mul(n):
    e = Emitter(False)
    for j in range(n):
        e.emit(f"let b{j} = b[{j}] as u64;")
    for i in range(n):
        e.emit(f"let a{i} = a[{i}] as u64;")
        for j in range(n):
            e.acc(f"c{i + j}", f"a{i} * b{j}")
        e.emit(f"let q{i} = ((c{i} as u32).wrapping_mul(MU) & MASK) as u64;")
        for j in range(n):
            e.acc(f"c{i + j}", f"q{i} * P{j}")
        e.acc(f"c{i + 1}", f"c{i} >> W")
    return e, [c or "0" for c in top_columns(n)]


def scalar_sqr(n):
    e = Emitter(False)
    for i in range(n):
        e.emit(f"let a{i} = a[{i}] as u64;")
    for i in range(n):
        for j in range(i + 1, n):
            e.acc(f"c{i + j}", f"a{i} * a{j}")
    for k in range(1, 2 * n - 2):
        e.emit(f"c{k} <<= 1;")
    for i in range(n):
        e.acc(f"c{2 * i}", f"a{i} * a{i}")
    for i in range(n):
        e.emit(f"let q{i} = ((c{i} as u32).wrapping_mul(MU) & MASK) as u64;")
        for j in range(n):
            e.acc(f"c{i + j}", f"q{i} * P{j}")
        e.acc(f"c{i + 1}", f"c{i} >> W")
    return e, [c or "0" for c in top_columns(n)]


def simd_mul(n):
    e = Emitter(True)
    for i in range(n):
        e.emit(f"let a{i} = a[{i}];")
        for j in range(n):
            e.acc(f"c{i + j}", lambda h, i=i, j=j: extmul(h, f"a{i}", f"b[{j}]"))
        e.emit(f"let q{i} = v128_and(i32x4_mul(i32x4_shuffle::<0, 2, 4, 6>(c{i}lo, c{i}hi), mu), mask);")
        for j in range(n):
            e.acc(f"c{i + j}", lambda h, i=i, j=j: extmul(h, f"q{i}", f"p{j}"))
        e.acc(f"c{i + 1}", lambda h, i=i: f"u64x2_shr(c{i}{h}, W)")
    return e, top_columns(n)


def simd_sqr(n):
    e = Emitter(True)
    for i in range(n):
        for j in range(i + 1, n):
            e.acc(f"c{i + j}", lambda h, i=i, j=j: extmul(h, f"a[{i}]", f"a[{j}]"))
    for k in range(1, 2 * n - 2):
        for h in ("lo", "hi"):
            e.emit(f"c{k}{h} = u64x2_shl(c{k}{h}, 1);")
    for i in range(n):
        e.acc(f"c{2 * i}", lambda h, i=i: extmul(h, f"a[{i}]", f"a[{i}]"))
    for i in range(n):
        e.emit(f"let q{i} = v128_and(i32x4_mul(i32x4_shuffle::<0, 2, 4, 6>(c{i}lo, c{i}hi), mu), mask);")
        for j in range(n):
            e.acc(f"c{i + j}", lambda h, i=i, j=j: extmul(h, f"q{i}", f"p{j}"))
        e.acc(f"c{i + 1}", lambda h, i=i: f"u64x2_shr(c{i}{h}, W)")
    return e, top_columns(n)


def scalar_fn(name, args, body_fn, n, inline):
    e, cols = body_fn(n)
    out = [f"#[inline({inline})]\npub fn {name}({args}) -> [u32; {n}] {{"]
    out += [f"    {l}" for l in e.lines]
    out.append(f"    let mut r = [0u32; {n}];")
    out.append("    let mut carry = 0u64;")
    for k, col in enumerate(cols):
        out.append(f"    let v = {col} + carry;")
        out.append(f"    r[{k}] = (v & MASK64) as u32;")
        if k < n - 1:
            out.append("    carry = v >> W;")
    out.append("    r\n}")
    return "\n".join(out)


def simd_fn(name, args, body_fn, n):
    e, cols = body_fn(n)
    out = [f"#[inline(always)]\npub fn {name}({args}) -> [v128; {n}] {{"]
    out.append("    let mu = u32x4_splat(MU);")
    out.append("    let mask = u32x4_splat(MASK);")
    out.append("    let mask64 = u64x2_splat(MASK as u64);")
    out += [f"    let p{j} = p_splat({j});" for j in range(n)]
    out += [f"    {l}" for l in e.lines]
    out.append(f"    let mut r = [u32x4_splat(0); {n}];")
    out.append("    let (mut clo, mut chi) = (u64x2_splat(0), u64x2_splat(0));")
    for k, col in enumerate(cols):
        if col is None:
            out.append("    let (vlo, vhi) = (clo, chi);")
        else:
            out.append(f"    let (vlo, vhi) = (u64x2_add({col}lo, clo), u64x2_add({col}hi, chi));")
        out.append(f"    r[{k}] = i32x4_shuffle::<0, 2, 4, 6>(v128_and(vlo, mask64), v128_and(vhi, mask64));")
        if k < n - 1:
            out.append("    (clo, chi) = (u64x2_shr(vlo, W), u64x2_shr(vhi, W));")
    out.append("    r\n}")
    return "\n".join(out)


def p_splat_source(n):
    rows = []
    for start in range(0, n, 3):
        rows.append("    " + ", ".join(f"u32x4(P[{j}], P[{j}], P[{j}], P[{j}])" for j in range(start, min(start + 3, n))) + ",")
    body = "\n".join(rows)
    return f'''/// p limbs splatted to all four lanes. Read through `black_box` so LLVM
/// cannot fold the splat into a 64-bit constant: core::arch's extmul is a
/// generic `mul(zext, zext)`, and once one operand becomes a u64x2 constant
/// the backend emits `i64x2.mul`, which V8 emulates on arm64 (NEON has no
/// 64-bit lane multiply) instead of a single UMULL.
/// `scripts/check.sh simd-codegen` guards this in CI.
static P_SPLAT: [v128; {n}] = [
{body}
];

#[inline(always)]
fn p_splat(j: usize) -> v128 {{
    core::hint::black_box(P_SPLAT[j])
}}
'''


BODIES = {
    "mont_mul": lambda n, inline: scalar_fn("mont_mul", f"a: &[u32; {n}], b: &[u32; {n}]", scalar_mul, n, inline),
    "mont_sqr": lambda n, inline: scalar_fn("mont_sqr", f"a: &[u32; {n}]", scalar_sqr, n, inline),
    "mul4": lambda n, inline: simd_fn("mul4", f"a: &[v128; {n}], b: &[v128; {n}]", simd_mul, n),
    "sqr4": lambda n, inline: simd_fn("sqr4", f"a: &[v128; {n}]", simd_sqr, n),
}


def limbs(value, n):
    assert 0 <= value < 1 << (n * W)
    return [(value >> (W * i)) & ((1 << W) - 1) for i in range(n)]


def check_bounds(preset):
    """The bounds the kernels rely on (documented in msm_simd/u29.rs):
    every u64 column of an interleaved product stays below 2^64, and
    R = 2^(n*29) exceeds 4p so that sums of weakly reduced values (below 4p)
    are valid Montgomery inputs."""
    p, n = preset["modulus"], preset["limbs"]
    assert p % 2 == 1, "the modulus must be odd"
    assert 2 * n * (1 << (2 * W)) + (1 << (64 - W)) <= 1 << 64, "a u64 column can overflow"
    assert (1 << (n * W)) > 4 * p, "R must exceed 4p"
    assert (n - 1) * W < p.bit_length(), "a limb is unused"
    assert preset["ark_bits"] % 64 == 0 and p < 1 << preset["ark_bits"]


def expected_constants(preset):
    """The limb constants the kernels and their callers rely on."""
    check_bounds(preset)
    p, n, ark = preset["modulus"], preset["limbs"], preset["ark_bits"]
    return {
        "P": limbs(p, n),
        "P2": limbs(2 * p, n),
        "MU": (-pow(p, -1, 1 << W)) % (1 << W),
        "ONE": limbs(pow(2, n * W, p), n),
        # mont_mul(a * 2^ark, TO) = a * 2^(n*29): arkworks' Montgomery form
        # to this one.
        "TO": limbs(pow(2, 2 * n * W - ark, p), n),
        # and back.
        "FROM": limbs(pow(2, ark, p), n),
    }


def check_constants(preset):
    """Compare every limb constant the constants module defines with the
    values derived from the preset's modulus. Returns a list of errors."""
    path = CRATE / preset["constants_file"]
    text = path.read_text()
    path = path.relative_to(CRATE.parent.parent)
    found = {}
    for name, body in re.findall(r"const (\w+): \[u32; \d+\] = \[([^\]]*)\];", text):
        found[name] = [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", body)]
    for name, value in re.findall(r"const (\w+): u32 = (0x[0-9a-fA-F]+|\d+);", text):
        found[name] = int(value, 0)
    errors = []
    expected = expected_constants(preset)
    for name in ("P", "P2", "MU"):
        if name not in found:
            errors.append(f"{path}: missing constant {name}")
    for name, value in found.items():
        if name in expected and value != expected[name]:
            errors.append(f"{path}: {name} does not match the modulus 0x{preset['modulus']:x}")
    return errors


def rust_constants(name):
    """The preset's limb constants as Rust items, for its constants module."""
    preset = FIELDS[name]
    n = preset["limbs"]
    expected = expected_constants(preset)
    docs = {
        "P": "p in 29-bit limbs.",
        "P2": "2p in 29-bit limbs.",
        "ONE": f"R mod p = 2^{n * W} mod p, the Montgomery form of 1.",
        "TO": f"2^{2 * n * W - preset['ark_bits']} mod p: `mont_mul(a * 2^{preset['ark_bits']}, TO) = a * 2^{n * W}`.",
        "FROM": f"2^{preset['ark_bits']} mod p: `mont_mul(a * 2^{n * W}, FROM) = a * 2^{preset['ark_bits']}`.",
    }
    out = []
    for key in ("P", "P2", "MU", "ONE", "TO", "FROM"):
        value = expected[key]
        if key == "MU":
            out.append(f"/// -p^-1 mod 2^{W}.\npub const MU: u32 = 0x{value:08x};")
            continue
        rows = [
            "    " + ", ".join(f"0x{limb:08x}" for limb in value[i:i + 8]) + ","
            for i in range(0, n, 8)
        ]
        out.append(f"/// {docs[key]}\npub const {key}: [u32; {n}] = [\n" + "\n".join(rows) + "\n];")
    return "\n".join(out)


def render(name):
    preset = FIELDS[name]
    fns = preset["functions"]
    n = preset["limbs"]
    check_bounds(preset)
    scalar = [f for f in fns if not f.endswith("4")]
    simd = [f for f in fns if f.endswith("4")]
    header = f'''//! GENERATED by {SCRIPT} - do not edit.
//! Regenerate with `python3 {SCRIPT}`; CI runs it with `--check`.
//! Field preset `{name}`: {preset["title"]},
//! p = 0x{preset["modulus"]:0{preset["ark_bits"] // 4}x},
//! limb constants from `{preset["constants"]}` (checked against p).
//!
//! Fully unrolled {n}x29 Montgomery kernels: {", ".join(f"`{f}`" for f in fns)}
//! (scalar, and 4-way simd128 for wasm32).
#![allow(unused_mut, unused_assignments, clippy::all)]

use {preset["constants"]}::{{MASK, MU, P, W}};
const MASK64: u64 = MASK as u64;
'''
    consts = "\n".join(f"const P{j}: u64 = P[{j}] as u64;" for j in range(n))
    src = [header, consts]
    inline = preset.get("scalar_inline", "always")
    for f in scalar:
        src += ["", BODIES[f](n, inline)]
    src += [
        "",
        "#[cfg(target_arch = \"wasm32\")]\npub use simd_gen::*;",
        "#[cfg(target_arch = \"wasm32\")]\nmod simd_gen {",
        "use core::arch::wasm32::*;\nuse super::{MASK, MU, P, W};\n",
        p_splat_source(n),
    ]
    src.append("\n\n".join(BODIES[f](n, inline) for f in simd))
    src.append("}\n")
    return "\n".join(src)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--field", choices=sorted(FIELDS), action="append",
                        help="preset to generate (default: all)")
    parser.add_argument("--check", action="store_true",
                        help="write nothing; fail if a file differs from its generated form")
    parser.add_argument("--constants", choices=sorted(FIELDS),
                        help="print the preset's limb constants as Rust and exit")
    args = parser.parse_args()
    if args.constants:
        print(rust_constants(args.constants))
        return
    failed = False
    for name in args.field or sorted(FIELDS):
        preset = FIELDS[name]
        errors = check_constants(preset)
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        failed |= bool(errors)
        path = CRATE / preset["output"]
        text = render(name)
        current = path.read_text() if path.exists() else ""
        rel = path.relative_to(CRATE.parent.parent)
        if args.check:
            if current != text:
                failed = True
                print(f"error: {rel} is stale; run python3 {SCRIPT}", file=sys.stderr)
                sys.stderr.writelines(list(difflib.unified_diff(
                    current.splitlines(True), text.splitlines(True),
                    f"{rel} (committed)", f"{rel} (generated)"))[:80])
            else:
                print(f"{rel}: up to date ({name})")
        elif not errors:
            if current != text:
                path.write_text(text)
                print(f"wrote {rel} ({name})")
            else:
                print(f"{rel}: unchanged ({name})")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
