import hashlib
import secrets
import hmac
from crypto.secp256k1 import G, n, scalar_mult, point_add, is_on_curve
from crypto.modmath import inv_mod

def keygen():
    d = secrets.randbelow(n - 1) + 1     # d dans [1, n-1]
    Q = scalar_mult(d, G)                # Q = d×G
    return d, Q

def hash_message(msg):
    # msg est en bytes ; on transforme le hash SHA-256 en entier
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")

def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()

def generate_k(d, msg):
    x = d.to_bytes(32, "big")
    h1 = hashlib.sha256(msg).digest()
    h1 = (int.from_bytes(h1, "big") % n).to_bytes(32, "big")   # bits2octets
    V = b"\x01" * 32
    K = b"\x00" * 32

    K = _hmac(K, V + b"\x00" + x + h1)
    V = _hmac(K, V)
    K = _hmac(K, V + b"\x01" + x + h1)
    V = _hmac(K, V)

    while True:
        V = _hmac(K, V)
        k = int.from_bytes(V, "big")
        if 1 <= k < n:
            return k
        K = _hmac(K, V + b"\x00")
        V = _hmac(K, V)


def sign(d, msg, k=None):
    if k is not None and not (1 <= k < n):
        raise ValueError("k doit être dans [1, n-1]")
    e = hash_message(msg)
    k_utilise = generate_k(d, msg) if k is None else k
    R = scalar_mult(k_utilise, G)
    r = R[0] % n
    s = inv_mod(k_utilise, n) * (e + r * d) % n
    if r == 0 or s == 0:
        raise ValueError("signature degeneree, k inutilisable")
    if s > n // 2:        # low-s
        s = n - s
    return (r, s)


def verify(Q, msg, signature):
    r, s = signature

    # 1. contrôles d'entrée
    if Q is None or not is_on_curve(Q):
        return False
    if not (1 <= r < n and 1 <= s <= n // 2):
        return False

    # 2. le calcul que tu as fait à la main
    e = hash_message(msg)
    w = inv_mod(s, n)
    u1 = e * w % n
    u2 = r * w % n
    P = point_add(scalar_mult(u1, G), scalar_mult(u2, Q))

    # 3. P = O est invalide, sinon on compare
    if P is None:
        return False
    return P[0] % n == r