// Writes v4_circuit_inputs.json from the TypeScript model of the v4 circuits in
// 0xCurvy/curvy-monorepo (packages/zk-circuits), whose own tests feed the same model to the
// circuits. From that package's folder:
//
//   CIRCUIT_PRIME=bls12381 ZK_CIRCUITS_DIR=$PWD node --import tsx <this file>
//
// Values are drawn afresh on every run.
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const circuits = process.env.ZK_CIRCUITS_DIR;
if (!circuits || process.env.CIRCUIT_PRIME !== "bls12381") throw new Error("set ZK_CIRCUITS_DIR and CIRCUIT_PRIME=bls12381");
const load = (file: string) => import(path.join(circuits, file));
const { aggregationV4Inputs, floorProtocolFee, makeNote, noteOwnerHash, spendKey, withdrawalV4Inputs } = await load("test/v4/_helpers/hashSpendWitness.ts");
const { bindCalldataFor } = await load("src/v2/calldataBinding.ts");
const { portalRecoveryWords } = await load("src/v4/portalRecovery.ts");

const TOKEN = 2n;
const RATE = 3n;
const GAS_FEE = 10n;
const MAX_INPUTS = 5;

const bound = (inputs: Record<string, unknown>, words: bigint[]) => {
  const { commitment, x, y } = bindCalldataFor("bls12381", words);
  return { circuitInput: { ...inputs, x }, words, commitment, x, y };
};
const padding = (pkHash: bigint) => makeNote(pkHash, 0n, TOKEN);
const spender = spendKey();
const inputNotes = [makeNote(spender.pkHash, 400n, TOKEN), makeNote(spender.pkHash, (1n << 96n) - 1n, TOKEN), padding(spender.pkHash), padding(spender.pkHash), padding(spender.pkHash)];

const destinationAddress = 0xc0ffee00000000000000000000000000000000c0n;
const withdrawal = withdrawalV4Inputs({ key: spender, inputNotes, destinationAddress, tokenId: TOKEN });

const total = 400n + (1n << 96n) - 1n;
const sent = 900n;
const fee = GAS_FEE + floorProtocolFee(sent, RATE);
const deliveries = [`0x${"a1".repeat(1592)}`, `0x${"b2".repeat(24)}`, `0x${"c3".repeat(1592)}`];
const aggregation = aggregationV4Inputs({
  key: spender,
  inputNotes,
  outputNotes: [makeNote(spendKey().pkHash, sent, TOKEN), makeNote(spender.pkHash, total - sent - fee, TOKEN), padding(spender.pkHash)],
  feeNote: makeNote(spendKey().pkHash, fee, TOKEN),
  gasFee: GAS_FEE,
  protocolFeePerThousand: RATE,
  deliveries,
});

// The blinding is 254 bits, more than a note secret.
const blinding = BigInt(`0x${randomBytes(32).toString("hex")}`) & ((1n << 254n) - 1n);
const ownerHash = noteOwnerHash(makeNote(spender.pkHash, 0n, 0n, blinding));
const call = {
  chainId: 42161n,
  portal: "0x00000000000000000000000000000000000012ab",
  token: "0x00000000000000000000000000000000000000cd",
  to: "0x000000000000000000000000000000000000beef",
};
const recoveryWords = portalRecoveryWords({ ownerHash, ...call });
const [, chainId, portal, token, to] = recoveryWords;

const vectors = {
  source: "curvy-monorepo packages/zk-circuits, written by v4_circuit_inputs.mts",
  maxInputs: MAX_INPUTS,
  maxOutputs: 3,
  withdrawal: bound({ ...withdrawal.inputs, destinationAddress }, withdrawal.words),
  aggregation: { ...bound({ ...aggregation.inputs, deliveryHash: aggregation.deliveryHash }, aggregation.words), deliveries },
  portalRecovery: {
    call,
    ...bound({ sk: spender.sk, blinding, ownerHash, chainId, portal, token, to }, recoveryWords),
  },
};
const target = path.join(path.dirname(fileURLToPath(import.meta.url)), "v4_circuit_inputs.json");
writeFileSync(target, `${JSON.stringify(vectors, (_, value) => (typeof value === "bigint" ? value.toString() : value), 2)}\n`);
