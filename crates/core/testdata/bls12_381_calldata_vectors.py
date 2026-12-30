#!/usr/bin/env python3
"""Writes bls12_381_calldata_vectors.json beside this file.

    python3 -I crates/core/testdata/bls12_381_calldata_vectors.py

The vectors cover the calldata binding over the BLS12-381 scalar field. They are
computed from the definitions with the Python standard library only:
Poseidon from poseidon_bls12_381_constants.json (checked against
poseidon_bls12_381_vectors.json before anything is written), Keccak-256 and
SHA-256 for the domain constant. Output is
deterministic. Field elements are decimal strings.
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
R = 52435875175126190479447740508185965837690552500527637822603658699938581184513
COMMITMENT_TAG = b"curvy.calldata.commitment.v1"
WORDS_PER_HASH = 15


# ── Poseidon ────────────────────────────────────────────────────────────────────

_PARAMS = json.loads((HERE / "poseidon_bls12_381_constants.json").read_text())
assert int(_PARAMS["field"]) == R
N_ROUNDS_F = _PARAMS["nRoundsF"]
assert N_ROUNDS_F == 8


def poseidon(inputs):
    """circomlib's Poseidon over R: x^5, 8 full rounds, R_P partial rounds."""
    params = _PARAMS["arities"][str(len(inputs))]
    t, n_rounds_p = params["t"], params["nRoundsP"]
    c = [int(value) for value in params["C"]]
    m = [[int(value) for value in row] for row in params["M"]]
    state = [0] + [value % R for value in inputs]
    for round_index in range(N_ROUNDS_F + n_rounds_p):
        full = round_index < N_ROUNDS_F // 2 or round_index >= N_ROUNDS_F // 2 + n_rounds_p
        for i in range(t):
            state[i] = (state[i] + c[round_index * t + i]) % R
            if full or i == 0:
                state[i] = pow(state[i], 5, R)
        state = [sum(m[x][y] * state[y] for y in range(t)) % R for x in range(t)]
    return state[0]


def check_poseidon():
    vectors = json.loads((HERE / "poseidon_bls12_381_vectors.json").read_text())
    for vector in vectors:
        inputs = [int(value) for value in vector["inputs"]]
        assert poseidon(inputs) == int(vector["output"]), vector["arity"]


# ── Keccak-256 (the original padding, as Ethereum's keccak256) ──────────────────

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rotl(value, shift):
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & _MASK if shift else value


def _keccak_f(lanes):
    for rc in _RC:
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl(lanes[x][y], _ROT[x][y])
        lanes = [
            [b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)]
            for x in range(5)
        ]
        lanes[0][0] ^= rc
    return lanes


def keccak256(data):
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += b"\x00" * (-len(padded) % rate)
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            lanes[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        lanes = _keccak_f(lanes)
    out = b"".join(lanes[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


def check_keccak():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


# ── Notes, calldata binding ─────────────────────────────────────────────────────

def commitment_domain():
    return int.from_bytes(hashlib.sha256(COMMITMENT_TAG).digest(), "big") % R


def calldata_commitment(words):
    state = (commitment_domain() + len(words)) % R
    for start in range(0, len(words), WORDS_PER_HASH):
        chunk = words[start:start + WORDS_PER_HASH]
        chunk = chunk + [0] * (WORDS_PER_HASH - len(chunk))
        state = poseidon([state] + chunk)
    return state


def calldata_challenge(words, commitment):
    data = b"".join(word.to_bytes(32, "big") for word in words) + commitment.to_bytes(32, "big")
    return int.from_bytes(keccak256(data), "big") % R


def calldata_evaluation(words, x):
    accumulator = 0
    for word in reversed(words):
        accumulator = (accumulator * x + word) % R
    return accumulator


def bind_calldata(words):
    commitment = calldata_commitment(words)
    x = calldata_challenge(words, commitment)
    return {
        "commitment": str(commitment),
        "y": str(calldata_evaluation(words, x)),
        "x": str(x),
    }


# ── Merkle trees ────────────────────────────────────────────────────────────────

def decimals(values):
    return [str(value) for value in values]


# ── Vectors ─────────────────────────────────────────────────────────────────────

def field_stream(label, count):
    """Deterministic field elements: SHA-256 of a label and a counter, reduced."""
    return [
        int.from_bytes(hashlib.sha256(f"{label}/{i}".encode()).digest(), "big") % R
        for i in range(count)
    ]


def calldata_vectors():
    large = field_stream("calldata-large", 30)
    cases = [
        ("one word", [7]),
        ("words 1, 2, 3", [1, 2, 3]),
        ("zero and r - 1", [0, R - 1, 0, R - 1]),
        ("fourteen words", large[:14]),
        ("one full Poseidon call", large[:15]),
        ("one word into the second call", large[:16]),
        ("two full Poseidon calls", large[:30]),
    ]
    return [{"name": name, "words": decimals(words), **bind_calldata(words)} for name, words in cases]


def main():
    check_poseidon()
    check_keccak()
    vectors = {
        "_comment": (
            "Calldata binding vectors over the BLS12-381 scalar field, computed by "
            "bls12_381_calldata_vectors.py from the definitions: Poseidon from "
            "poseidon_bls12_381_constants.json, Keccak-256 and SHA-256 from the "
            "Python implementation in that file."
        ),
        "calldata": calldata_vectors(),
    }
    (HERE / "bls12_381_calldata_vectors.json").write_text(json.dumps(vectors, indent=1) + "\n")


if __name__ == "__main__":
    main()
