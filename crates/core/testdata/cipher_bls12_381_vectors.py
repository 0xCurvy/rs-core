#!/usr/bin/env python3
"""Writes cipher_bls12_381_vectors.json beside this file.

    python3 -I crates/core/testdata/cipher_bls12_381_vectors.py

Each row is one encryption of (amount, token) under the note cipher of
`curvy_core::bls12_381::cipher`. The key material is the note's shared secret,
x mod R for the secp256k1 x coordinate x of its one-time spending public key
(spendingKeyX, below 2^256), and the ephemeral point R = (R.x, R.y) of G1.

- Rows with a spendingPubKey take the announcement R and the spending public key
  from the `send` entries of stealth_bls12_381_vectors.json; R is recomputed as
  r·G1 here and compared.
- The other rows choose the integer x, at and around the bounds of the reduction,
  and a point R of G1.

The cipher is computed with the standard-library Python model of
bls12_381_witness_vectors.py (AES-256 checked against FIPS-197, HKDF-SHA256 from
hmac and hashlib, G1 arithmetic). Nothing is imported from the Rust crate.
Output is deterministic. Field elements are decimal strings.
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location(
    "bls12_381_witness_vectors", HERE / "bls12_381_witness_vectors.py"
)
model = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(model)

R = model.R
G1 = model.G1

AMOUNT_TOKEN_PAIRS = [
    (0, 0),
    (1_000_000, 5),
    (R - 1, R - 1),
    (
        17042815251365818907218275206802619813341675761102087521090529494556020406758,
        3819627810373378006798356016813903334965974967943954285245604615532125275579,
    ),
]

# x values at and around the bounds of the reduction modulo R.
BOUNDARY_X = [
    0,
    1,
    R - 1,
    R,
    R + 1,
    2**255,
    2**256 - 1,
]


def row(index, x, point, spending_pub_key=None):
    secret = model.shared_secret_of(x)
    amount, token = AMOUNT_TOKEN_PAIRS[index % len(AMOUNT_TOKEN_PAIRS)]
    encrypted_amount, encrypted_token = model.encrypt(amount, token, secret, point)
    out = {
        "amount": str(amount),
        "token": str(token),
        "spendingKeyX": str(x),
        "sharedSecret": str(secret),
    }
    if spending_pub_key is not None:
        out["spendingPubKey"] = spending_pub_key
    out["ephemeralKey"] = [str(point[0]), str(point[1])]
    out["encryptedAmount"] = str(encrypted_amount)
    out["encryptedToken"] = str(encrypted_token)
    return out


def announced_rows(start):
    stealth = json.loads((HERE / "stealth_bls12_381_vectors.json").read_text())
    rows = []
    for offset, entry in enumerate(stealth["send"]):
        point = tuple(int(value) for value in entry["R"].split("."))
        assert model.g1_mul(int(entry["r"]), G1) == point, "R = r·G1"
        x = int(entry["spendingPubKey"].split(".")[0])
        rows.append(row(start + offset, x, point, entry["spendingPubKey"]))
    return rows


def point_with_leading_zero_byte():
    """The first multiple of G1 whose x fits in 47 bytes."""
    scalar = 1
    while True:
        point = model.g1_mul(scalar, G1)
        if point[0] < 2**376:
            return point
        scalar += 1


def boundary_rows(start):
    points = [
        G1,
        model.g1_mul(2, G1),
        model.g1_mul(R - 1, G1),
        model.g1_mul(model.ephemeral_scalar(0), G1),
        model.g1_mul(model.ephemeral_scalar(1), G1),
        point_with_leading_zero_byte(),
        model.g1_mul(model.ephemeral_scalar(2), G1),
    ]
    assert len(points) == len(BOUNDARY_X)
    return [
        row(start + offset, x, point)
        for offset, (x, point) in enumerate(zip(BOUNDARY_X, points))
    ]


def main():
    model.check_aes()
    model.check_curve()
    rows = announced_rows(0)
    rows += boundary_rows(len(rows))
    reduced = [int(r["spendingKeyX"]) >= R for r in rows]
    assert sum(reduced) >= 4 and reduced.count(False) >= 4
    assert any(int(r["ephemeralKey"][0]) < 2**376 for r in rows)
    doc = {
        "version": "bls12-381-v1",
        "note": (
            "BLS12-381 note cipher vectors. Each row encrypts (amount, token) under "
            "sharedSecret = spendingKeyX mod r and the ephemeral point ephemeralKey = (R.x, R.y). "
            "Rows with spendingPubKey come from the send entries of stealth_bls12_381_vectors.json. "
            "Regenerate with: python3 -I crates/core/testdata/cipher_bls12_381_vectors.py"
        ),
        "cipher": rows,
    }
    (HERE / "cipher_bls12_381_vectors.json").write_text(json.dumps(doc, indent=1) + "\n")


if __name__ == "__main__":
    main()
