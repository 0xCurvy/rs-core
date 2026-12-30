# Threat model

The library runs inside an application that holds a user's keys. It does no
network or file access for the protocol: the application supplies every input.

## What is protected

The account secret, spend keys, nullifier keys, view keys, note secrets, amounts
and token ids before they are public, and the witness of a proof.

## Who is untrusted

| Source | What it can supply |
|---|---|
| anyone posting to the chain | announcements, portal records, short records, calldata |
| payers and payees | address records, view public keys, amounts |
| indexers, RPC nodes and Curvy services | records, notes tree data and snapshots, fees, chain and pool ids |
| artifact hosts | witness graphs, proving keys, chunk manifests |

Outside the model: a compromised device, operating system or JavaScript host, and
a modified build of the application. Code that runs in the same process as the
library can read its secrets.

## What the library checks

| Input | Check |
|---|---|
| field elements | canonical encoding, below the modulus |
| view public key | the FIPS 203 encapsulation key check |
| records | exact length; scan tags compared in constant time |
| recovery phrase, passkey blob | word list and checksum; key unwrap and account check id |
| graphs, keys, manifests | the caller's SHA-256 pin before use, with size limits on graphs |
| note amounts | 1 to 2^96 - 1 |
| proofs | verified against the verification key before they are returned |

## What the caller has to check

- **Pins** come from the application or the verifier contract, never from the host
  that serves the artifact.
- **A scanned payment is a candidate** until its note id is the one on chain.
- **An address record** is bound to the intended recipient by the caller: the
  record does not prove who made it.
- **The fee view key** opens the fee notes, and a fee is a fixed share of what left the
  payer: its holder learns about how much each payment moved. Guard it like a secret.
- **An account challenge** proves possession of the view key only.
- **Fee rates, fee owner, notes roots, chain and pool ids** come from a source the
  application trusts, and are the pool's current ones.
- **Secrets the library returns** (device copies, phrases, view key seeds) are the
  caller's to erase. Erasure covers the library's own buffers, not copies made by
  the host's runtime.
- **Randomness** supplied by the host is the host's responsibility.

## Side channels

Secret-dependent operations are written to run on a fixed schedule where their
documentation says so. `tools/leakage` measures them natively and in WASM. Power,
electromagnetic and fault attacks are outside the model.
