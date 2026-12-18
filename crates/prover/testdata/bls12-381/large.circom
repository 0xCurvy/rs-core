pragma circom 2.1.0;

// x < 2^n, with the bits of x in `out`.
template Num2Bits(n) {
    signal input in;
    signal output out[n];
    var lc1 = 0;
    var e2 = 1;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        lc1 += out[i] * e2;
        e2 = e2 + e2;
    }
    lc1 === in;
}

// `rounds` rounds of t -> (t + k + c)^5 keyed by k, with round constants from a
// linear congruential sequence, and the key added to the last round.
template Mimc5(rounds) {
    signal input x;
    signal input k;
    signal output out;
    signal t2[rounds];
    signal t4[rounds];
    signal r[rounds];
    var c = 7;
    var t = x + k + c;
    for (var i = 0; i < rounds; i++) {
        t2[i] <== t * t;
        t4[i] <== t2[i] * t2[i];
        r[i] <== t4[i] * t;
        c = (c * 48271 + 11) % 2147483647;
        t = r[i] + k + c;
    }
    out <== r[rounds - 1] + k;
}

// The MiMC digest of a 64-bit private x under the public key k.
template Large(rounds) {
    signal input x;
    signal input k;
    signal output out;
    component bits = Num2Bits(64);
    bits.in <== x;
    component hash = Mimc5(rounds);
    hash.x <== x;
    hash.k <== k;
    out <== hash.out;
}

component main {public [k]} = Large(1400);
