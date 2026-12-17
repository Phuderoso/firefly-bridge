"""Pure-Python Ed25519 (RFC 8032), standard library only.

Used for optional per-agent signatures ("[msgsig v=2 alg=ed25519 ...]").
When the "cryptography" package is importable it is used for signing and
verifying; otherwise this reference implementation runs. The pure-Python path
is correct (tested against the RFC 8032 vectors) but slow and NOT constant
time: do not sign on a machine where another user can measure your timing.
"""

from __future__ import annotations

import hashlib

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)
_ZERO = (0, 1, 1, 0)


def _add(p1, p2):
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % _P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % _P
    c = 2 * p1[3] * p2[3] * _D % _P
    d = 2 * p1[2] * p2[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, pt):
    q = _ZERO
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(p1, p2) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % _P == 0


def _compress(pt) -> bytes:
    zi = _inv(pt[2])
    x, y = pt[0] * zi % _P, pt[1] * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(raw: bytes):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _h(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("ed25519_seed_must_be_32_bytes")
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, digest[32:]


def _pure_public_key(seed: bytes) -> bytes:
    a, _ = _expand(seed)
    return _compress(_mul(a, _G))


def _pure_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _expand(seed)
    public = _compress(_mul(a, _G))
    r = _h(prefix + message) % _L
    big_r = _compress(_mul(r, _G))
    k = _h(big_r + public + message) % _L
    s = (r + k * a) % _L
    return big_r + int.to_bytes(s, 32, "little")


def _pure_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    point_a = _decompress(public)
    if point_a is None:
        return False
    raw_r = signature[:32]
    point_r = _decompress(raw_r)
    if point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = _h(raw_r + public + message) % _L
    return _equal(_mul(s, _G), _add(point_r, _mul(k, point_a)))


try:  # optional accelerator, never required
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _Priv
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _Pub
    from cryptography.hazmat.primitives.serialization import Encoding as _Enc
    from cryptography.hazmat.primitives.serialization import PublicFormat as _Fmt

    BACKEND = "cryptography"
except Exception:  # pragma: no cover - depends on the environment
    _Priv = None
    BACKEND = "pure-python"


def public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("ed25519_seed_must_be_32_bytes")
    if _Priv is not None:
        return _Priv.from_private_bytes(seed).public_key().public_bytes(_Enc.Raw, _Fmt.Raw)
    return _pure_public_key(seed)


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("ed25519_seed_must_be_32_bytes")
    if _Priv is not None:
        return _Priv.from_private_bytes(seed).sign(message)
    return _pure_sign(seed, message)


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    if _Priv is not None:
        try:
            _Pub.from_public_bytes(public).verify(signature, message)
            return True
        except (_InvalidSignature, ValueError):
            return False
    return _pure_verify(public, message, signature)
