pragma circom 2.1.0;

// Iterated squaring with a public offset: one quadratic constraint per round.
template Bls12381Fixture(rounds) {
    signal input x;
    signal input y;
    signal output out;
    signal output sum;

    signal acc[rounds + 1];
    acc[0] <== x;
    for (var i = 0; i < rounds; i++) {
        acc[i + 1] <== acc[i] * acc[i] + y;
    }
    out <== acc[rounds];
    sum <== x * y + 7;
}

component main {public [y]} = Bls12381Fixture(8);
