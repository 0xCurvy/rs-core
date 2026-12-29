#!/usr/bin/env python3
"""Writes hash_ownership_bls12_381_vectors.json beside this file.

    python3 -I crates/core/testdata/hash_ownership_bls12_381_vectors.py

The inputs (account secrets, spend secrets, note fields, note secrets) are those of
hash_ownership_vectors.json. Every output is recomputed over the BLS12-381 scalar
field from the definitions with the Python standard library only: Poseidon from
poseidon_bls12_381_constants.json (checked against poseidon_bls12_381_vectors.json
first) and domain tags as SHA-256(label) mod r. Output is deterministic. Field
elements are decimal strings; keys are 32-byte big-endian hex.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
R = 52435875175126190479447740508185965837690552500527637822603658699938581184513

_spec = importlib.util.spec_from_file_location("protocol_vectors", HERE / "bls12_381_protocol_vectors.py")
_protocol = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_protocol)
poseidon = _protocol.poseidon


def tag(label):
    return int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % R


def be32(value):
    return value.to_bytes(32, "big").hex()


def main():
    _protocol.check_poseidon()
    source = json.loads((HERE / "hash_ownership_vectors.json").read_text())
    labels = source["labels"]
    sk_tag = tag(labels["spendSecretDomain"])
    nk_tag = tag(labels["nullifierKeyDomain"])
    owner_tag = tag(labels["ownerDomain"])
    note_id_tag = tag(labels["noteIdDomain"])
    nullifier_tag = tag(labels["nullifierDomain"])

    def pk_hash(sk):
        return poseidon([sk_tag, sk])

    def nullifier_key(sk):
        return poseidon([nk_tag, sk])

    def secret(entry):
        return int(entry["spendSecret"], 16)

    pk_of_old = {}
    spend_secrets = []
    for entry in source["spendSecrets"]:
        sk = secret(entry)
        spend_secrets.append(
            {
                "accountSecret": entry["accountSecret"],
                "spendSecret": entry["spendSecret"],
                "pkHash": str(pk_hash(sk)),
                "nullifierKey": be32(nullifier_key(sk)),
            }
        )
        pk_of_old[entry["pkHash"]] = sk
    imported = []
    for entry in source["importedSpendSecrets"]:
        sk = secret(entry)
        imported.append(
            {
                "spendSecret": entry["spendSecret"],
                "pkHash": str(pk_hash(sk)),
                "nullifierKey": be32(nullifier_key(sk)),
            }
        )
        pk_of_old.setdefault(entry["pkHash"], sk)

    def owner_hash(pk, shared):
        return poseidon([owner_tag, pk, shared])

    def note_id(owner, amount, token):
        return poseidon([note_id_tag, owner, amount, token])

    notes = []
    for entry in source["notes"]:
        owner = owner_hash(int(entry["pkHash"]), int(entry["sharedSecret"]))
        notes.append(
            {
                "pkHash": entry["pkHash"],
                "sharedSecret": entry["sharedSecret"],
                "amount": entry["amount"],
                "token": entry["token"],
                "ownerHash": str(owner),
                "noteId": str(note_id(owner, int(entry["amount"]), int(entry["token"]))),
            }
        )
    nullifiers = []
    for entry in source["nullifiers"]:
        nk = int(entry["nullifierKey"], 16)
        note = int(entry["noteId"])
        nullifiers.append(
            {
                "nullifierKey": entry["nullifierKey"],
                "noteId": entry["noteId"],
                "nullifier": str(poseidon([nullifier_tag, nk, note])),
            }
        )
    delivered = []
    for entry in source["deliveredNotes"]:
        pk = pk_hash(pk_of_old[entry["pkHash"]])
        shared = int(entry["noteSecret"], 16)
        owner = owner_hash(pk, shared)
        delivered.append(
            {
                "pkHash": str(pk),
                "noteSecret": entry["noteSecret"],
                "amount": entry["amount"],
                "token": entry["token"],
                "sharedSecret": str(shared),
                "ownerHash": str(owner),
                "noteId": str(note_id(owner, int(entry["amount"]), int(entry["token"]))),
            }
        )
    vectors = {
        "_comment": "Hash note ownership vectors over the BLS12-381 scalar field. "
        "Inputs are those of hash_ownership_vectors.json; every output is recomputed "
        "by hash_ownership_bls12_381_vectors.py: domainTags are SHA-256(label) mod r, "
        "pkHash = Poseidon(SK_DOMAIN, sk), nullifierKey = Poseidon(NK_DOMAIN, sk), "
        "ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret), "
        "noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token), "
        "nullifier = Poseidon(NULLIFIER_DOMAIN, nullifierKey, noteId).",
        "labels": labels,
        "domainTags": {
            "spendSecret": str(sk_tag),
            "nullifierKey": str(nk_tag),
            "owner": str(owner_tag),
            "noteId": str(note_id_tag),
            "nullifier": str(nullifier_tag),
        },
        "spendSecrets": spend_secrets,
        "importedSpendSecrets": imported,
        "rejectedFieldElements": [be32(R), be32(R + 1), "ff" * 32],
        "notes": notes,
        "nullifiers": nullifiers,
        "deliveredNotes": delivered,
    }
    (HERE / "hash_ownership_bls12_381_vectors.json").write_text(json.dumps(vectors, indent=1) + "\n")


if __name__ == "__main__":
    main()
