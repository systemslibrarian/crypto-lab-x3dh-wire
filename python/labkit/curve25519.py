"""X25519 and XEdDSA in plain Python, for this classroom game only.

This code is slow, and the time it needs depends on the private key. Never use it for real data.

X25519 follows RFC 7748, sections 5 and 6.1. XEdDSA lets one X25519 key pair also make and check
signatures, as the lab on the page does. Its point arithmetic follows RFC 8032, section 5.1.
The kit's tests compare this file with the values published in both documents.
"""

import hashlib
import secrets

P = 2**255 - 19  # coordinates are numbers below this prime
Q = 2**252 + 27742317777372353535851937790883648493  # the order of the base point
D = -121665 * pow(121666, -1, P) % P  # the constant in the Edwards curve equation


def _private_number(private_key):
    """RFC 7748, section 5: set and clear five fixed bits, then read the key as a number."""
    return int.from_bytes(private_key, "little") & (2**254 - 8) | 2**254


def x25519(private_key, public_key):
    """The 32-byte DH value of one private and one public key. All zeros is refused."""
    k = _private_number(private_key)
    u = int.from_bytes(public_key, "little") % 2**255
    x2, z2, x3, z3, swapped = 1, 0, u, 1, 0
    for position in reversed(range(255)):
        bit = k >> position & 1
        if bit != swapped:
            x2, z2, x3, z3 = x3, z3, x2, z2
        swapped = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a, c * b
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, u * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swapped:
        x2, z2 = x3, z3
    value = x2 * pow(z2, P - 2, P) % P
    if value == 0:
        raise ValueError("the DH value is all zeros")
    return value.to_bytes(32, "little")


def new_key_pair():
    private_key = secrets.token_bytes(32)
    return {"private": private_key, "public": x25519(private_key, (9).to_bytes(32, "little"))}


# ---------- Points on the Edwards form of the curve, as (X, Y, Z, T) ----------


def _point(y):
    """The point with this y and an even x, or None when the curve has no such point."""
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - square) % P:
        return None
    x = P - x if x & 1 else x
    return x, y, 1, x * y % P


def _add(first, second):
    x1, y1, z1, t1 = first
    x2, y2, z2, t2 = second
    a, b = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    c, d = 2 * t1 * t2 * D % P, 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _multiply(number, point):
    total = (0, 1, 1, 0)
    while number:
        if number & 1:
            total = _add(total, point)
        point = _add(point, point)
        number >>= 1
    return total


def _encode(point):
    """32 bytes: y, with the lowest bit of x stored in the top bit."""
    x, y, z, _ = point
    inverse = pow(z, -1, P)
    return (y * inverse % P | (x * inverse % P & 1) << 255).to_bytes(32, "little")


BASE = _point(4 * pow(5, -1, P) % P)


def _hash_number(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % Q


# ---------- XEdDSA: signatures with an X25519 key pair ----------


def sign(private_key, message):
    """A 64-byte signature. It is different every time, because it uses fresh random bytes."""
    secret = _private_number(private_key)
    if _encode(_multiply(secret, BASE))[31] & 0x80:
        secret = -secret  # choose the one of the two possible points that has an even x
    secret %= Q
    signer = _encode(_multiply(secret, BASE))
    nonce = _hash_number(b"\xfe" + b"\xff" * 31, secret.to_bytes(32, "little"), message, secrets.token_bytes(64))
    first_half = _encode(_multiply(nonce, BASE))
    second_half = (nonce + _hash_number(first_half, signer, message) * secret) % Q
    return first_half + second_half.to_bytes(32, "little")


def verify(public_key, message, signature):
    """True when the private key of this X25519 public key signed exactly this message."""
    u = int.from_bytes(public_key, "little") % 2**255
    second_half = int.from_bytes(signature[32:], "little")
    if len(signature) != 64 or second_half >= Q or u >= P - 1:
        return False
    signer = _point((u - 1) * pow(u + 1, -1, P) % P)
    if signer is None:
        return False
    x, y, _, t = signer
    challenge = _hash_number(signature[:32], _encode(signer), message)
    check = _add(_multiply(second_half, BASE), _multiply(challenge, (P - x, y, 1, P - t)))
    return _encode(check) == signature[:32]
