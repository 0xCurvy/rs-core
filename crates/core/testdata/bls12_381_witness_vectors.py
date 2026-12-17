#!/usr/bin/env python3
"""Writes bls12_381_witness_vectors.json beside this file.

    python3 -I crates/core/testdata/bls12_381_witness_vectors.py

The vectors cover the BLS12-381 withdrawal and aggregation witnesses: note
commitments, the ephemeral-key encoding, the note cipher, the two signing
messages and every witness field except the public key and the signature. They
are computed from the definitions with the Python standard library only:
Poseidon from poseidon_bls12_381_constants.json (checked against
poseidon_bls12_381_vectors.json before anything is written), BLS12-381 G1
arithmetic, HKDF-SHA256 from hmac and hashlib, and AES-256 in this file (checked
against FIPS-197 and cipher_bls12_381_vectors.json). Output is deterministic.
Field elements are decimal strings.

Owner public keys are the Jubjub public keys of eddsa_jubjub_vectors.json. A
note's shared secret is x mod R for an x below 2^256 (spendingKeyX), the
secp256k1 x coordinate of its one-time spending public key; the owner hash, the
nullifier and the cipher all take x mod R. About 55% of the notes have x >= R.

cipher_bls12_381_vectors.py imports the AES, HKDF and G1 functions of this file.
"""
import hashlib
import hmac
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

# BLS12-381: base field q, group order r (also the scalar field Curvy hashes over).
Q = 4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787
R = 52435875175126190479447740508185965837690552500527637822603658699938581184513
G1 = (
    0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
    0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1,
)
COMPRESSED_FLAG = 0x80
LARGEST_Y_FLAG = 0x20
NOTE_KEY_SALT = b"curvy/agg-note/v1"
NOTE_KEY_INFO = b"curvy/agg-note/v1:amount+token"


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


# ── AES-256 (encryption only) ───────────────────────────────────────────────────

def _xtime(a):
    return ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1


def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ _xtime(p)  # p *= 3 in GF(2^8)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09  # q /= 3
        x = q
        for shift in range(1, 5):
            x ^= ((q << shift) | (q >> (8 - shift))) & 0xFF
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _make_sbox()


def _expand_key(key):
    assert len(key) == 32
    words = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        word = list(words[i - 1])
        if i % 8 == 0:
            word = word[1:] + word[:1]
            word = [SBOX[b] for b in word]
            word[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            word = [SBOX[b] for b in word]
        words.append([a ^ b for a, b in zip(words[i - 8], word)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(15)]


def aes256_encrypt_block(round_keys, block):
    state = [b ^ k for b, k in zip(block, round_keys[0])]
    for round_index in range(1, 15):
        state = [SBOX[b] for b in state]
        # ShiftRows: byte (row r, column c) moves to column c - r.
        state = [state[(4 * ((c + r) % 4)) + r] for c in range(4) for r in range(4)]
        if round_index != 14:
            mixed = []
            for c in range(4):
                a = state[4 * c:4 * c + 4]
                for r in range(4):
                    mixed.append(
                        _xtime(a[r]) ^ (_xtime(a[(r + 1) % 4]) ^ a[(r + 1) % 4])
                        ^ a[(r + 2) % 4] ^ a[(r + 3) % 4]
                    )
            state = mixed
        state = [b ^ k for b, k in zip(state, round_keys[round_index])]
    return bytes(state)


def check_aes():
    round_keys = _expand_key(bytes(range(32)))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes256_encrypt_block(round_keys, block).hex() == "8ea2b7ca516745bfeafc49904b496089"


def ctr64_keystream(key, counter_block, length):
    """AES-256-CTR with a 64-bit big-endian counter in the last 8 bytes."""
    round_keys = _expand_key(key)
    prefix, counter = counter_block[:8], int.from_bytes(counter_block[8:], "big")
    out = b""
    while len(out) < length:
        out += aes256_encrypt_block(round_keys, prefix + (counter % 2**64).to_bytes(8, "big"))
        counter += 1
    return out[:length]


# ── Note cipher ─────────────────────────────────────────────────────────────────

def hkdf_sha256(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block = b"", b""
    for counter in range(1, -(-length // 32) + 1):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
    return out[:length]


def shared_secret_of(x):
    """The note's shared secret: the secp256k1 x coordinate reduced modulo R."""
    assert 0 <= x < 2**256
    return x % R


def keystream_pads(shared_secret, ephemeral):
    """The pads for the canonical shared secret (below R) and the point R."""
    assert 0 <= shared_secret < R
    key = hkdf_sha256(shared_secret.to_bytes(32, "big"), NOTE_KEY_SALT, NOTE_KEY_INFO, 32)
    counter_block = hashlib.sha256(
        ephemeral[0].to_bytes(48, "big") + ephemeral[1].to_bytes(48, "big")
    ).digest()[:16]
    stream = ctr64_keystream(key, counter_block, 64)
    return int.from_bytes(stream[:32], "big") % R, int.from_bytes(stream[32:], "big") % R


def encrypt(amount, token, shared_secret, ephemeral):
    pad_amount, pad_token = keystream_pads(shared_secret, ephemeral)
    return (amount + pad_amount) % R, (token + pad_token) % R


def check_cipher():
    vectors = json.loads((HERE / "cipher_bls12_381_vectors.json").read_text())["cipher"]
    for vector in vectors:
        ephemeral = tuple(int(value) for value in vector["ephemeralKey"])
        secret = shared_secret_of(int(vector["spendingKeyX"]))
        assert secret == int(vector["sharedSecret"])
        encrypted = encrypt(int(vector["amount"]), int(vector["token"]), secret, ephemeral)
        assert encrypted == (int(vector["encryptedAmount"]), int(vector["encryptedToken"]))


# ── BLS12-381 G1 and the ephemeral-key encoding ─────────────────────────────────

def g1_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % Q == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, Q) % Q
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, Q) % Q
    x = (slope * slope - a[0] - b[0]) % Q
    return x, (slope * (a[0] - x) - a[1]) % Q


def g1_mul(scalar, point):
    result = None
    while scalar:
        if scalar & 1:
            result = g1_add(result, point)
        point = g1_add(point, point)
        scalar >>= 1
    return result


def compress(point):
    """The 48-byte Zcash compressed encoding of a non-identity G1 point."""
    x, y = point
    data = bytearray(x.to_bytes(48, "big"))
    assert data[0] & 0xE0 == 0
    data[0] |= COMPRESSED_FLAG
    if y > Q - y:
        data[0] |= LARGEST_Y_FLAG
    return bytes(data)


def ephemeral_case(scalar):
    point = g1_mul(scalar, G1)
    data = compress(point)
    return {
        "scalar": str(scalar),
        "point": [str(point[0]), str(point[1])],
        "compressed": data.hex(),
        "limbs": [str(int.from_bytes(data[:24], "big")), str(int.from_bytes(data[24:], "big"))],
    }


def check_curve():
    assert (G1[1] ** 2 - G1[0] ** 3 - 4) % Q == 0
    assert g1_mul(R, G1) is None
    assert compress(G1).hex() == (
        "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
        "6c55e83ff97a1aeffb3af00adb22c6bb"
    )


# ── Deterministic inputs ────────────────────────────────────────────────────────

def derived(label, index, modulus):
    digest = hashlib.sha256(f"{label}/{index}".encode()).digest()
    return int.from_bytes(digest, "big") % modulus


OWNER_KEYS = [
    (int(vector["publicKey"]["x"]), int(vector["publicKey"]["y"]))
    for vector in json.loads((HERE / "eddsa_jubjub_vectors.json").read_text())["seedSignatures"]
]
assert len(OWNER_KEYS) >= 13


def ephemeral_scalar(index):
    return 1 + derived("curvy.bls12-381.witness.ephemeral", index, R - 1)


def note_json(label, index, amount, token, ephemeral_index):
    owner = OWNER_KEYS[index % len(OWNER_KEYS)]
    case = ephemeral_case(ephemeral_scalar(ephemeral_index))
    spending_key_x = derived(f"{label}/shared", index, 2**256)
    return {
        "ownerPub": [str(owner[0]), str(owner[1])],
        "spendingKeyX": str(spending_key_x),
        "sharedSecret": str(shared_secret_of(spending_key_x)),
        "amount": str(amount),
        "token": str(token),
        "ephemeralScalar": case["scalar"],
        "ephemeralKey": case["limbs"],
        "viewTag": str(derived(f"{label}/tag", index, 256)),
    }


def parse(note):
    owner = tuple(int(value) for value in note["ownerPub"])
    assert shared_secret_of(int(note["spendingKeyX"])) == int(note["sharedSecret"])
    return {
        "owner": owner,
        "shared": int(note["sharedSecret"]),
        "amount": int(note["amount"]),
        "token": int(note["token"]),
        "ephemeral": ephemeral_point(note),
        "limbs": [int(value) for value in note["ephemeralKey"]],
        "tag": int(note["viewTag"]),
    }


def ephemeral_point(note):
    return g1_mul(int(note["ephemeralScalar"]), G1)


def owner_hash(note):
    return poseidon([note["owner"][0], note["owner"][1], note["shared"]])


def note_id(note):
    return poseidon([owner_hash(note), note["amount"], note["token"]])


def nullifier(note):
    return poseidon([note["shared"], note["owner"][0], note["owner"][1]])


def flat_note(note):
    return [str(v) for v in (note["owner"][0], note["owner"][1], note["shared"], note["amount"], note["token"])]


def encrypted_pair(note):
    return encrypt(note["amount"], note["token"], note["shared"], note["ephemeral"])


def flat_encrypted(note):
    amount, token = encrypted_pair(note)
    return [str(v) for v in (amount, token, note["limbs"][0], note["limbs"][1], note["tag"])]


def proof_json(label, index, depth):
    return {
        "leafIndex": str(derived(f"{label}/leaf", index, 2**depth)),
        "siblings": [str(derived(f"{label}/sibling{index}", level, R)) for level in range(depth)],
    }


def flat_proof(proof):
    return [proof["leafIndex"]] + proof["siblings"]


# ── Witnesses ───────────────────────────────────────────────────────────────────

def withdrawal_case(name, count):
    label = f"curvy.bls12-381.witness.withdrawal.{name}"
    notes = [
        note_json(label, i, 1000 * (i + 1) + derived(label + "/amount", i, 5000), 7 + (i % 2), 100 + i)
        for i in range(count)
    ]
    parsed = [parse(note) for note in notes]
    proofs = [proof_json(label, i, 4) for i in range(count)]
    destination = derived(label + "/destination", 0, 2**160)
    token_id = 7
    total = sum(note["amount"] for note in parsed) % R
    nullifiers = [nullifier(note) for note in parsed]
    message = poseidon(nullifiers + [destination, total, token_id])
    notes_root = derived(label + "/root", 0, R)
    return {
        "name": name,
        "notes": notes,
        "proofs": proofs,
        "notesRoot": str(notes_root),
        "destinationAddress": str(destination),
        "tokenId": str(token_id),
        "nullifiers": [str(v) for v in nullifiers],
        "total": str(total),
        "message": str(message),
        "expected": {
            "inputNotes": [flat_note(note) for note in parsed],
            "inputNoteInclusionProofs": [flat_proof(proof) for proof in proofs],
            "notesRoot": str(notes_root),
            "destinationAddress": str(destination),
            "tokenId": str(token_id),
        },
    }


def aggregation_case(name, inputs, outputs):
    label = f"curvy.bls12-381.witness.aggregation.{name}"
    input_notes = [note_json(label + "/in", i, 5000 + 11 * i, 7, 200 + i) for i in range(inputs)]
    output_notes = [note_json(label + "/out", i, 900 + 13 * i, 7, 300 + i) for i in range(outputs)]
    fee_note = note_json(label + "/fee", 0, 3, 7, 400)
    proofs = [proof_json(label, i, 4) for i in range(inputs)]
    parsed_outputs = [parse(note) for note in output_notes]
    parsed_fee = parse(fee_note)
    output_ids = [note_id(note) for note in parsed_outputs]
    encrypted = [encrypted_pair(note) for note in parsed_outputs + [parsed_fee]]
    output_note_hash = poseidon(output_ids)
    encrypted_hash = poseidon([value for pair in encrypted for value in pair])
    message = poseidon([output_note_hash, encrypted_hash])
    notes_root = derived(label + "/root", 0, R)
    fee_key = OWNER_KEYS[5]
    protocol_fee = 3
    gas_fee = derived(label + "/gas", 0, 10**9)
    return {
        "name": name,
        "inputNotes": input_notes,
        "inputProofs": proofs,
        "outputNotes": output_notes,
        "feeNote": fee_note,
        "notesRoot": str(notes_root),
        "protocolFeePerThousand": str(protocol_fee),
        "gasFee": str(gas_fee),
        "feeNotePublicKey": [str(fee_key[0]), str(fee_key[1])],
        "outputNoteIds": [str(v) for v in output_ids],
        "outputNoteHash": str(output_note_hash),
        "encrypted": [[str(a), str(t)] for a, t in encrypted],
        "encryptedNoteDataHash": str(encrypted_hash),
        "message": str(message),
        "expected": {
            "inputNotes": [flat_note(parse(note)) for note in input_notes],
            "inputNoteInclusionProofs": [flat_proof(proof) for proof in proofs],
            "outputNotes": [flat_note(note) for note in parsed_outputs],
            "feeNote": flat_note(parsed_fee),
            "encryptedNoteData": [flat_encrypted(note) for note in parsed_outputs + [parsed_fee]],
            "notesRoot": str(notes_root),
            "protocolFeePerThousand": str(protocol_fee),
            "gasFee": str(gas_fee),
            "feeNotePublicKey": [str(fee_key[0]), str(fee_key[1])],
        },
    }


def ephemeral_vectors():
    scalars = [1, R - 1, 2] + [ephemeral_scalar(i) for i in range(8)]
    cases = [ephemeral_case(scalar) for scalar in scalars]
    flags = {int(case["compressed"][:2], 16) & LARGEST_Y_FLAG for case in cases}
    assert flags == {0, LARGEST_Y_FLAG}, "both y signs are covered"
    return cases


def check_secret_coverage(withdrawals, aggregations):
    """Some note's secret is reduced from an x at or above R, and some is not."""
    notes = [note for case in withdrawals for note in case["notes"]]
    for case in aggregations:
        notes += case["inputNotes"] + case["outputNotes"] + [case["feeNote"]]
    reduced = [int(note["spendingKeyX"]) >= R for note in notes]
    assert any(reduced) and not all(reduced)


def main():
    check_poseidon()
    check_aes()
    check_cipher()
    check_curve()
    withdrawals = [
        withdrawal_case("empty", 0),
        withdrawal_case("three-notes", 3),
        withdrawal_case("maximum", 13),
    ]
    aggregations = [
        aggregation_case("one-output", 1, 1),
        aggregation_case("two-outputs", 3, 2),
        aggregation_case("maximum", 4, 7),
    ]
    check_secret_coverage(withdrawals, aggregations)
    vectors = {
        "_comment": (
            "BLS12-381 witness vectors computed by bls12_381_witness_vectors.py from the "
            "definitions: Poseidon from poseidon_bls12_381_constants.json, the note cipher from "
            "HKDF-SHA256 and a pure-Python AES-256, G1 arithmetic and the 48-byte compressed "
            "ephemeral-key encoding. Owner keys are the public keys of eddsa_jubjub_vectors.json. "
            "A note's sharedSecret is spendingKeyX mod r."
        ),
        "ephemeral": ephemeral_vectors(),
        "withdrawals": withdrawals,
        "aggregations": aggregations,
    }
    (HERE / "bls12_381_witness_vectors.json").write_text(json.dumps(vectors, indent=1) + "\n")


if __name__ == "__main__":
    main()
