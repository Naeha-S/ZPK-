"""
eckit.py — from-scratch secp256k1 elliptic-curve arithmetic.

No dependencies. Pure big-int math. Shared by zkserver.py and zkclient.py
so both sides of the protocol use the exact same primitives.
"""

import hashlib

P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A  = 0
B  = 7
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G  = (Gx, Gy)
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def inverse_mod(k, mod):
    return pow(k, mod - 2, mod)


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        m = (3 * x1 * x1 + A) * inverse_mod(2 * y1, P) % P
    else:
        m = (y2 - y1) * inverse_mod((x2 - x1) % P, P) % P
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k, point):
    k = k % N
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def is_on_curve(point):
    if point is None:
        return True
    x, y = point
    return (y * y - (x ** 3 + A * x + B)) % P == 0


def derive_secret(password: str) -> int:
    h = hashlib.sha256(password.encode()).digest()
    x = int.from_bytes(h, "big") % N
    return x if x != 0 else 1


def point_to_hex(pt):
    if pt is None:
        return None
    return [hex(pt[0]), hex(pt[1])]


def point_from_hex(data):
    if data is None:
        return None
    return (int(data[0], 16), int(data[1], 16))
