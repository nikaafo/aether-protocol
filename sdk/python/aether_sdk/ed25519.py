"""Ed25519 (RFC 8032) — стандартная библиотека, без зависимостей.

Зачем свой: контракт Aether требует проверять подпись receipt **офлайн**, а
``sdk/python`` сознательно не тянет зависимостей (``cryptography``/``pynacl``).
Здесь ровно то, что нужно: ``sign`` и ``verify`` по RFC 8032 §5.1.

Это не «криптография на коленке»: реализация сверена с официальными тест-
векторами RFC 8032 (§7.1) в ``tests/test_ed25519.py``. Для продакшена с
аппаратными ключами всё равно нужен нормальный keystore — но проверка подписи
не должна требовать установки пакетов.
"""

import hashlib
import hmac

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x):
    return pow(x, P - 2, P)


def _recover_x(y, sign):
    """x из y на кривой Эдвардса (RFC 8032 §5.1.3)."""
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _point_add(p, q):
    # Extended homogeneous coordinates (x, y, z, t) — сложение в одном слое.
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * 2 * D * t2 % P
    d = z1 * 2 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _point_mul(scalar, point):
    result = (0, 1, 1, 0)
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _point_encode(point):
    x, y, z, _ = point
    z_inv = _inv(z)
    x = x * z_inv % P
    y = y * z_inv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _point_decode(data):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


_GY = 4 * _inv(5) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def public_key_from_seed(seed):
    """32-байтовый seed -> 32-байтовый публичный ключ."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    hashed = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(hashed[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _point_encode(_point_mul(scalar, G))


def sign(seed, message):
    """Возвращает ``(public_key, signature64)`` (RFC 8032 §5.1.6)."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    hashed = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(hashed[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = hashed[32:]
    public = _point_encode(_point_mul(scalar, G))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_encoded = _point_encode(_point_mul(r, G))
    k = int.from_bytes(
        hashlib.sha512(r_encoded + public + message).digest(), "little"
    ) % L
    s = (r + k * scalar) % L
    return public, r_encoded + s.to_bytes(32, "little")


def verify(public_key, message, signature):
    """True, если ``signature`` — валидная подпись ``message`` ключом ``public_key``."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    point_a = _point_decode(public_key)
    point_r = _point_decode(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % L
    # [s]B == R + [k]A
    left = _point_encode(_point_mul(s, G))
    right = _point_encode(_point_add(point_r, _point_mul(k, point_a)))
    return hmac.compare_digest(left, right)


def public_key_from_hex(text):
    """64 hex символа (``0x`` разрешён) -> 32 байта."""
    cleaned = text.strip()
    if cleaned.startswith("0x") or cleaned.startswith("0X"):
        cleaned = cleaned[2:]
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError("public key must be 32 bytes, got %d" % len(raw))
    return raw
