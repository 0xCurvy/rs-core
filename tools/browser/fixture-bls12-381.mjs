// Pins of the BLS12-381 fixture in crates/prover/testdata/bls12-381 (see that
// directory's README for how each file is made). `files` are relative to
// crates/prover/testdata.
export const bls12381Fixture = {
  files: {
    zkey: 'bls12-381/fixture.zkey',
    compact: 'bls12-381/fixture.czkey',
    graph: 'bls12-381/fixture.graph.v1.bin',
    graphV2: 'bls12-381/fixture.graph.v2.bin',
    graphV2Zstd: 'bls12-381/fixture.graph.v2.zst',
    manifest: 'bls12-381/fixture.manifest',
    wtns: 'bls12-381/fixture.wtns',
    vk: 'bls12-381/fixture.vk.json',
    publicSignals: 'bls12-381/snarkjs-public.json',
    proof: 'bls12-381/snarkjs-proof.json',
  },
  zkeySha256: 'd68b16b09429c080600b98c00227476021b6fc1f6fa33d0c16baa1709dd51503',
  compactZkeySha256: 'f7fbfe2435c6a05055d87c36937cec384fc0597d86167abc4c530728d1affadd',
  graphSha256: '64b3aa3ffdfd48b8010418bdf151ad73d2a26313aa7f4526e03d03642210f6c5',
  graphV2Sha256: '03e1172abc10244307673b7c26fcd42c61f29f620a7c448529d46c24ab5fa531',
  graphV2ZstdSha256: '184036a2422466a2b37405cb5dc58e36318c921a0619fab0a7103365cf0ee899',
  manifestSha256: 'ad93ae8d6f3c3f465cc2f9a5c0331295e25f9f34519058989c7f02ecfd904b05',
  wtnsSha256: '97a51003c1232b60901789aa62d2ce4901c22bb26b6d04a727314300f6b67a43',
  verifyingKeyDigest: 'b9a201f161c8c400a6a155c98728b83d0196702ba74ef4569a76057ef0ded688',
};

// Pins of the realistically sized circuit in crates/prover/testdata/bls12-381
// (`large.*`): 4264 constraints, a QAP domain of 8192, and A, B, C and H queries
// of more than 4096 points. Only its compact zkey is committed. `files` are
// relative to crates/prover/testdata.
export const bls12381LargeFixture = {
  files: {
    compact: 'bls12-381/large.czkey',
    graph: 'bls12-381/large.graph.v1.bin',
    wtns: 'bls12-381/large.wtns',
    input: 'bls12-381/large.input.json',
    vk: 'bls12-381/large.vk.json',
    publicSignals: 'bls12-381/large.snarkjs-public.json',
    proof: 'bls12-381/large.snarkjs-proof.json',
  },
  zkeySha256: '628a4b5792704171ede4d7ff255a351b1101f2764ed5cc00ffc8509d5f4353ea',
  compactZkeySha256: '5f640f025c1803d9cbde98595e8543f676e06250ef5fb2f370bdc9cb35919724',
  graphSha256: '0e8cd912a3419a0cb62c35b00977ec5a684105d3ac4cc5e2eb943884a2d4895a',
  wtnsSha256: 'd733236874e08e08cf9e19904fca7bfd2480384c1a2273e3665db7388c508246',
  verifyingKeyDigest: 'c349227e86b504014a0d5a52c376ffdcd74e15575b8e757bc1aec279b0ee147f',
  numConstraints: 4264,
  numPublic: 2,
  assignmentSize: 4266,
};
