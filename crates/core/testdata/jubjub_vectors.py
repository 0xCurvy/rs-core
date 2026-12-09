#!/usr/bin/env python3
"""Writes jubjub_vectors.json beside this file from a pure-Python Jubjub model.

    python3 -I crates/core/testdata/jubjub_vectors.py

The model uses the affine twisted Edwards addition law, double-and-add scalar
multiplication, Tonelli-Shanks square roots and the Zcash/ZIP 216 point
encoding, with the Python standard library only. Output is deterministic.
Field elements and scalars are decimal strings; byte strings are lowercase hex.
"""
import hashlib
import json
from pathlib import Path

Q = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
R = 6554484396890773809930967563523245729705921265872317281365359162392183254199
COFACTOR = 8
A = Q - 1
D = (-10240 * pow(10241, -1, Q)) % Q
GENERATOR = (
    8076246640662884909881801758704306714034609987455869804520522091855516602923,
    13262374693698910701929044844600465831413122818447359594527400194675274060458,
)
IDENTITY = (0, 1)


def inverse(value):
    value %= Q
    assert value != 0, 'inverse of zero'
    return pow(value, -1, Q)


def is_square(value):
    value %= Q
    return value == 0 or pow(value, (Q - 1) // 2, Q) == 1


def sqrt(value):
    """Tonelli-Shanks square root modulo Q, or None for a non-square."""
    value %= Q
    if value == 0:
        return 0
    if not is_square(value):
        return None
    s, t = 0, Q - 1
    while t % 2 == 0:
        s, t = s + 1, t // 2
    z = next(z for z in range(2, 1000) if not is_square(z))
    m, c, u, root = s, pow(z, t, Q), pow(value, t, Q), pow(value, (t + 1) // 2, Q)
    while u != 1:
        i, power = 0, u
        while power != 1:
            power, i = power * power % Q, i + 1
        b = pow(c, 1 << (m - i - 1), Q)
        m, c, u, root = i, b * b % Q, u * b * b % Q, root * b % Q
    assert root * root % Q == value
    return root


def on_curve(point):
    x, y = point
    return (A * x * x + y * y - 1 - D * x * x * y * y) % Q == 0


def add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = D * x1 * x2 * y1 * y2 % Q
    x3 = (x1 * y2 + y1 * x2) * inverse(1 + t) % Q
    y3 = (y1 * y2 - A * x1 * x2) * inverse(1 - t) % Q
    return x3, y3


def neg(point):
    return (-point[0]) % Q, point[1]


def mul(point, k):
    result, addend = IDENTITY, point
    while k:
        if k & 1:
            result = add(result, addend)
        addend = add(addend, addend)
        k >>= 1
    return result


def order(point):
    """Order of a point whose order divides 8 * R."""
    for candidate in [1, 2, 4, 8, R, 2 * R, 4 * R, 8 * R]:
        if mul(point, candidate) == IDENTITY:
            return candidate
    raise AssertionError('point order does not divide 8 * R')


def in_subgroup(point):
    return on_curve(point) and mul(point, R) == IDENTITY


def encode(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def recover_x(y, sign):
    """The x with the given low bit on the curve at y, or None."""
    y2 = y * y % Q
    x = sqrt((1 - y2) * inverse(A - D * y2))
    if x is None:
        return None
    if x & 1 != sign:
        x = (Q - x) % Q
    return x


def decode(encoding):
    """(point, None) for a valid encoding, or (None, reason)."""
    value = int.from_bytes(encoding, 'little')
    sign, y = value >> 255, value & ((1 << 255) - 1)
    if y >= Q:
        return None, 'nonCanonical'
    x = recover_x(y, sign)
    if x is None:
        return None, 'notOnCurve'
    if x == 0 and sign:
        return None, 'nonCanonical'
    point = (x, y)
    assert on_curve(point)
    if not in_subgroup(point):
        return None, 'notInSubgroup'
    return point, None


def h(label):
    return int.from_bytes(hashlib.sha256(label.encode()).digest(), 'little')


def dec(value):
    return str(value)


def le_hex(value):
    return value.to_bytes(32, 'little').hex()


def point_json(point):
    return {'x': dec(point[0]), 'y': dec(point[1]), 'encoding': encode(point).hex()}


def check_curve():
    assert Q % 4 == 1 and is_square(A), 'a must be a square'
    assert not is_square(D), 'd must be a non-square'
    assert D == (Q - 10240 * inverse(10241)) % Q
    assert on_curve(GENERATOR) and GENERATOR != IDENTITY
    assert mul(GENERATOR, R) == IDENTITY


def torsion_generator():
    """A point of order 8, from R times a full-group point."""
    y = 2
    while True:
        x = recover_x(y, 0)
        if x is not None:
            candidate = mul((x, y), R)
            if order(candidate) == 8:
                return candidate
        y += 1


def subgroup_bases(count):
    """Cofactor-cleared points from hashed y coordinates."""
    bases, counter = [], 0
    while len(bases) < count:
        y = h(f'curvy jubjub test base {counter}') % Q
        counter += 1
        x = recover_x(y, 0)
        if x is None:
            continue
        point = mul((x, y), COFACTOR)
        if point != IDENTITY:
            assert in_subgroup(point)
            bases.append(point)
    return bases


def classify_decimal(text, bound):
    """Canonical-decimal outcome: digits, then leading zero, then range.

    An input longer than the bound's digit count must be a digit string without
    a leading zero; a length limit and the range check agree on such inputs.
    """
    digits = bool(text) and all('0' <= c <= '9' for c in text)
    if len(text) > len(dec(bound)):
        assert digits and text[0] != '0', text
    if not digits:
        return 'invalidDecimal'
    if len(text) > 1 and text[0] == '0':
        return 'nonCanonicalDecimal'
    if int(text) >= bound:
        return 'outOfRange'
    return None


def scalar_outcomes(value):
    public = 'outOfRange' if value >= R else None
    secret = 'outOfRange' if value >= R else 'zero' if value == 0 else None
    return public, secret


def main():
    check_curve()
    generator = GENERATOR
    t8 = torsion_generator()
    torsion = [mul(t8, i) for i in range(8)]
    assert torsion[0] == IDENTITY and len(set(torsion)) == 8
    bases = subgroup_bases(3)

    multiples = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 16, 255, 256, 2**128, 2**251,
                 (R - 1) // 2, (R + 1) // 2, R - 8, R - 2, R - 1]
    multiples += [h(f'curvy jubjub generator scalar {i}') % R for i in range(4)]
    generator_multiples = []
    for k in multiples:
        point = mul(generator, k)
        assert in_subgroup(point)
        generator_multiples.append({'scalar': dec(k), **point_json(point)})

    scalars = [0, 1, 2, 3, 7, 8, (R - 1) // 2, R - 2, R - 1]
    scalars += [h(f'curvy jubjub scalar {i}') % R for i in range(3)]
    scalar_multiplications = []
    for index, base in enumerate([generator] + bases):
        for k in scalars + [h(f'curvy jubjub base {index} scalar')]:
            k %= R
            result = mul(base, k)
            scalar_multiplications.append({
                'base': point_json(base), 'scalar': dec(k), 'result': point_json(result)})

    g2, g3 = mul(generator, 2), mul(generator, 3)
    pairs = [(generator, generator), (generator, g2), (g2, g3), (generator, neg(generator)),
             (generator, IDENTITY), (IDENTITY, IDENTITY), (bases[0], bases[1]),
             (bases[1], bases[1]), (bases[2], neg(bases[2])), (bases[0], generator)]
    additions = []
    for p1, p2 in pairs:
        total = add(p1, p2)
        assert in_subgroup(total)
        additions.append({'p1': point_json(p1), 'p2': point_json(p2), 'sum': point_json(total)})
    negations = [{'point': point_json(p), 'negation': point_json(neg(p))}
                 for p in [IDENTITY, generator, g2, bases[0], bases[1]]]
    assert all(add(p, neg(p)) == IDENTITY for p in [generator, bases[0]])

    small_order = [{'x': dec(p[0]), 'y': dec(p[1]), 'order': order(p),
                    'encoding': encode(p).hex()} for p in torsion]

    invalid_points = []

    def invalid(point, description):
        reason = 'notOnCurve' if not on_curve(point) else 'notInSubgroup' if not in_subgroup(point) else None
        assert reason is not None, description
        invalid_points.append({'x': dec(point[0]), 'y': dec(point[1]), 'reason': reason,
                               'description': description})

    invalid((0, 0), 'off curve: (0, 0)')
    invalid((1, 1), 'off curve: (1, 1)')
    invalid((generator[0], (generator[1] + 1) % Q), 'off curve: generator with y + 1')
    invalid(((generator[0] + 1) % Q, generator[1]), 'off curve: generator with x + 1')
    invalid((Q - 1, Q - 1), 'off curve: (q - 1, q - 1)')
    invalid((bases[0][0], (bases[0][1] + 1) % Q), 'off curve: test base with y + 1')
    for i, point in enumerate(torsion[1:], start=1):
        invalid(point, f'small order {order(point)}: torsion point {i}')
    for i in [1, 2, 4]:
        invalid(add(generator, torsion[i]), f'mixed order: generator plus order-{order(torsion[i])} point')
    invalid(add(bases[0], torsion[1]), 'mixed order: test base plus order-8 point')
    invalid(add(mul(generator, h('curvy jubjub mixed') % R), torsion[3]),
            'mixed order: hashed multiple of the generator plus order-8 point')

    gx, gy = generator
    invalid_coordinate_decimals = []
    for x, y in [('', dec(gy)), ('a', dec(gy)), ('-1', dec(gy)), ('+1', dec(gy)), (' 1', dec(gy)),
                 ('1.0', dec(gy)), ('0x1', dec(gy)), ('01', dec(gy)), ('00', dec(gy)),
                 ('0' + dec(gx), dec(gy)), (dec(gx), '01'), (dec(gx), ''), (dec(gx), 'y'),
                 (dec(Q), dec(gy)), (dec(Q + 1), dec(gy)), (dec(gx + Q), dec(gy)),
                 (dec(gx), dec(gy + Q)), (dec(2**256), dec(gy)), ('1' + '0' * 77, dec(gy)),
                 (dec(gx), '9' * 100)]:
        reason = classify_decimal(x, Q) or classify_decimal(y, Q)
        assert reason is not None
        invalid_coordinate_decimals.append({'x': x, 'y': y, 'reason': reason})

    invalid_coordinate_bytes = [
        {'x': le_hex(gx + Q), 'y': le_hex(gy), 'reason': 'outOfRange'},
        {'x': le_hex(gx), 'y': le_hex(gy + Q), 'reason': 'outOfRange'},
        {'x': le_hex(Q), 'y': le_hex(1), 'reason': 'outOfRange'},
        {'x': le_hex(0), 'y': le_hex(Q + 1), 'reason': 'outOfRange'},
        {'x': le_hex(2**256 - 1), 'y': le_hex(gy), 'reason': 'outOfRange'},
    ]

    invalid_encodings = []

    def invalid_encoding(encoding, description):
        point, reason = decode(encoding)
        assert point is None, description
        invalid_encodings.append({'encoding': encoding.hex(), 'reason': reason,
                                  'description': description})

    def raw(y, sign):
        return (y | (sign << 255)).to_bytes(32, 'little')

    invalid_encoding(raw(Q, 0), 'y = q')
    invalid_encoding(raw(Q, 1), 'y = q with the sign bit')
    invalid_encoding(raw(Q + 1, 0), 'y = q + 1')
    lifted = next(p for p in (mul(generator, k) for k in range(1, 200)) if p[1] + Q < 2**255)
    invalid_encoding(raw(lifted[1] + Q, lifted[0] & 1), 'y + q for a subgroup point')
    invalid_encoding(raw(2**255 - 1, 0), 'y = 2^255 - 1')
    invalid_encoding(bytes([0xFF] * 32), 'all bits set')
    invalid_encoding(raw(1, 1), 'identity with the sign bit (x = 0)')
    invalid_encoding(raw(Q - 1, 1), 'order-2 point with the sign bit (x = 0)')
    off_curve_y = [y for y in range(2, 200) if recover_x(y, 0) is None][:3]
    for y in off_curve_y:
        invalid_encoding(raw(y, 0), f'no curve point with y = {y}')
        invalid_encoding(raw(y, 1), f'no curve point with y = {y}, sign bit set')
    for i, point in enumerate(torsion[1:], start=1):
        invalid_encoding(encode(point), f'small order {order(point)}: torsion point {i}')
    for i in [1, 2, 4]:
        invalid_encoding(encode(add(generator, torsion[i])),
                         f'mixed order: generator plus order-{order(torsion[i])} point')
    invalid_encoding(encode(add(bases[1], torsion[1])), 'mixed order: test base plus order-8 point')

    valid_encodings = [point_json(p) for p in [IDENTITY, generator, neg(generator), g2] + bases]
    for item in valid_encodings:
        point, reason = decode(bytes.fromhex(item['encoding']))
        assert reason is None and point == (int(item['x']), int(item['y']))

    scalar_decimals = []
    for text in ['', 'a', '-1', '+1', ' 1', '1 ', '1.0', '0x1', '01', '00', '007', '0', '1',
                 dec(R - 1), dec(R), dec(R + 1), dec(2**252), dec(2**256 - 1), dec(2**256),
                 '1' + '0' * 100]:
        rule = classify_decimal(text, R)
        if rule is not None:
            public = secret = rule
        else:
            public, secret = scalar_outcomes(int(text))
        scalar_decimals.append({'decimal': text, 'public': public, 'secret': secret})

    scalar_bytes = []
    for value in [0, 1, R - 1, R, R + 1, 2**252 - 1, 2**252, 2**255, 2**256 - 1]:
        public, secret = scalar_outcomes(value)
        scalar_bytes.append({'le': le_hex(value), 'public': public, 'secret': secret})

    vectors = {
        'meta': {
            'description': 'Jubjub vectors from the pure-Python model in jubjub_vectors.py: '
                           'affine twisted Edwards arithmetic and the Zcash/ZIP 216 encoding. '
                           'Field elements and scalars are decimal strings; byte strings are '
                           'lowercase hex; encodings are little-endian y with the low bit of x '
                           'in bit 255.',
            'regenerate': 'python3 -I crates/core/testdata/jubjub_vectors.py',
            'reasons': {
                'notOnCurve': 'the coordinates do not satisfy -x^2 + y^2 = 1 + d x^2 y^2, or no '
                              'curve point has the encoded y',
                'notInSubgroup': 'on the curve, outside the order-r subgroup',
                'nonCanonical': 'encoded y >= q, or x = 0 with the sign bit set',
                'invalidDecimal': 'not a non-empty string of ASCII digits',
                'nonCanonicalDecimal': 'leading zero',
                'outOfRange': 'value at or above the bound (q for coordinates, r for scalars)',
                'zero': 'zero secret scalar',
            },
        },
        'curve': {
            'baseFieldModulus': dec(Q),
            'subgroupOrder': dec(R),
            'cofactor': COFACTOR,
            'a': dec(A),
            'd': dec(D),
            'generator': point_json(generator),
            'identity': point_json(IDENTITY),
        },
        'generatorMultiples': generator_multiples,
        'scalarMultiplications': scalar_multiplications,
        'additions': additions,
        'negations': negations,
        'validEncodings': valid_encodings,
        'smallOrderPoints': small_order,
        'invalidPoints': invalid_points,
        'invalidCoordinateDecimals': invalid_coordinate_decimals,
        'invalidCoordinateBytes': invalid_coordinate_bytes,
        'invalidEncodings': invalid_encodings,
        'scalarDecimals': scalar_decimals,
        'scalarBytes': scalar_bytes,
    }
    out = Path(__file__).with_name('jubjub_vectors.json')
    out.write_text(json.dumps(vectors, indent=2) + '\n')
    print(f'wrote {out.name}: {len(generator_multiples)} generator multiples, '
          f'{len(scalar_multiplications)} scalar multiplications, '
          f'{len(invalid_points)} invalid points, {len(invalid_encodings)} invalid encodings')


if __name__ == '__main__':
    main()
