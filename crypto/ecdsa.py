"""ECDSA over prime-order short Weierstrass curves (Membre 2).

The default curve is secp256k1.  Passing ``curve=P256`` gives the NIST P-256
instance used by the official RFC 6979 test vectors.
"""
import hashlib
import hmac
import secrets

from crypto.modarith import inv_mod
from crypto.weierstrass import SECP256K1, P256, Point

# Réexport pratique pour les tests et les scripts.
__all__ = [
    "P256", "SECP256K1", "keygen", "hash_message", "generate_k", "sign",
    "verify", "sig_to_bytes", "sig_from_bytes", "pubkey_to_bytes",
    "pubkey_from_bytes", "sign_bytes", "verify_bytes",
]


def _curve(curve):
    return SECP256K1 if curve is None else curve


def _as_point(curve, value):
    """Convertit un Point ou un couple (x, y) en Point de la bonne courbe."""
    if isinstance(value, Point):
        if value.curve.name != curve.name:
            raise ValueError("point appartenant à une autre courbe")
        return value
    if value is None:
        return curve.infinity
    x, y = value
    return Point(x, y, curve)


def _bits2int(data: bytes, qlen: int) -> int:
    """RFC 6979, section 2.3.2 : garder les qlen bits de poids fort."""
    value = int.from_bytes(data, "big")
    extra = len(data) * 8 - qlen
    return value >> extra if extra > 0 else value


def _hash_to_int(msg: bytes, curve) -> int:
    return _bits2int(hashlib.sha256(msg).digest(), curve.n.bit_length()) % curve.n


def keygen(curve=SECP256K1):
    """Retourne (d, Q) avec d dans [1, n-1] et Q = dG (Q est un couple)."""
    curve = _curve(curve)
    d = secrets.randbelow(curve.n - 1) + 1
    Q = curve.scalar_mult(d, curve.G)
    return d, (Q.x, Q.y)


def hash_message(msg, curve=SECP256K1):
    """SHA-256 du message, tronqué à la taille de l'ordre puis réduit modulo n."""
    return _hash_to_int(msg, _curve(curve))


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def generate_k(d, msg, curve=SECP256K1):
    """Génère le nonce déterministe RFC 6979 (HMAC-SHA256)."""
    curve = _curve(curve)
    n = curve.n
    if not 1 <= d < n:
        raise ValueError("clé privée hors de [1, n-1]")
    qlen = n.bit_length()
    rlen = (qlen + 7) // 8

    digest = hashlib.sha256(msg).digest()
    z = _bits2int(digest, qlen)
    h1 = (z % n).to_bytes(rlen, "big")
    x = d.to_bytes(rlen, "big")

    V = b"\x01" * 32
    K = b"\x00" * 32
    K = _hmac(K, V + b"\x00" + x + h1)
    V = _hmac(K, V)
    K = _hmac(K, V + b"\x01" + x + h1)
    V = _hmac(K, V)

    while True:
        T = b""
        while len(T) * 8 < qlen:
            V = _hmac(K, V)
            T += V
        k = _bits2int(T, qlen)
        if 1 <= k < n:
            return k
        K = _hmac(K, V + b"\x00")
        V = _hmac(K, V)


def sign(d, msg, k=None, low_s=True, curve=SECP256K1):
    """Signe msg. ``low_s=False`` expose le mode vulnérable pour les démos."""
    curve = _curve(curve)
    n = curve.n
    if not 1 <= d < n:
        raise ValueError("clé privée hors de [1, n-1]")
    if k is not None and not (1 <= k < n):
        raise ValueError("k doit être dans [1, n-1]")

    e = _hash_to_int(msg, curve)
    k_utilise = generate_k(d, msg, curve=curve) if k is None else k
    R = curve.scalar_mult(k_utilise, curve.G)
    if R.is_infinity:
        raise ValueError("signature dégénérée, k inutilisable")
    r = R.x % n
    s = inv_mod(k_utilise, n) * (e + r * d) % n
    if r == 0 or s == 0:
        raise ValueError("signature dégénérée, k inutilisable")
    if low_s and s > n // 2:
        s = n - s
    return r, s


def verify(Q, msg, signature, low_s=True, curve=SECP256K1):
    """Vérifie une signature ECDSA. Retourne False pour une entrée invalide."""
    curve = _curve(curve)
    n = curve.n
    try:
        r, s = signature
        Q = _as_point(curve, Q)
        if Q.is_infinity or not curve.is_on_curve(Q):
            return False
        s_max = n // 2 if low_s else n - 1
        if not (1 <= r < n and 1 <= s <= s_max):
            return False

        e = _hash_to_int(msg, curve)
        w = inv_mod(s, n)
        u1 = e * w % n
        u2 = r * w % n
        P = curve.double_scalar_mult(u1, curve.G, u2, Q)
        return not P.is_infinity and P.x % n == r
    except (TypeError, ValueError, ZeroDivisionError, IndexError, OverflowError):
        return False


# ---------- Conversions en octets (interface commune de l'équipe) ----------

def sig_to_bytes(sig):
    """(r, s) -> 64 octets : r (32) || s (32), big-endian."""
    r, s = sig
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sig_from_bytes(data):
    if len(data) != 64:
        raise ValueError("une signature fait 64 octets")
    return int.from_bytes(data[:32], "big"), int.from_bytes(data[32:], "big")


def pubkey_to_bytes(Q):
    """Point secp256k1 -> 33 octets compressés (préfixe 02/03 + x)."""
    P = _as_point(SECP256K1, Q)
    if P.is_infinity or not SECP256K1.is_on_curve(P):
        raise ValueError("clé publique invalide")
    return SECP256K1.encode_point(P)


def pubkey_from_bytes(data):
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("clé publique compressée invalide")
    P = SECP256K1.decode_point(data)
    if P.is_infinity:
        raise ValueError("clé publique invalide")
    return P.x, P.y


# ---------- Enveloppes : sign/verify en octets ----------

def sign_bytes(d, msg, k=None, low_s=True):
    return sig_to_bytes(sign(d, msg, k=k, low_s=low_s))


def verify_bytes(pk, msg, sig, low_s=True):
    try:
        Q = pubkey_from_bytes(pk)
        return verify(Q, msg, sig_from_bytes(sig), low_s=low_s)
    except (ValueError, TypeError, IndexError, OverflowError):
        return False
