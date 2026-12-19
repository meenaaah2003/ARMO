import hashlib
import secrets
import hmac
from crypto.secp256k1 import G, n, p, b, scalar_mult, point_add, is_on_curve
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


def verify(Q, msg, signature, low_s=True):
    r, s = signature

    # 1. contrôles d'entrée
    if Q is None or not is_on_curve(Q):
        return False
    s_max = n // 2 if low_s else n - 1      # low_s=False : mode vulnérable (démo)
    if not (1 <= r < n and 1 <= s <= s_max):
        return False

    # 2. Vérification : P = u1·G + u2·Q, avec w = s^-1, u1 = e·w, u2 = r·w (mod n)
    e = hash_message(msg)
    w = inv_mod(s, n)
    u1 = e * w % n
    u2 = r * w % n
    P = point_add(scalar_mult(u1, G), scalar_mult(u2, Q))

    # 3. P = O est invalide, sinon on compare
    if P is None:
        return False
    return P[0] % n == r
# ---------- Conversions en octets (interface commune de l'équipe) ----------

def sig_to_bytes(sig):
    # (r, s) -> 64 octets : r (32) || s (32), big-endian
    r, s = sig
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")

def sig_from_bytes(data):
    if len(data) != 64:
        raise ValueError("une signature fait 64 octets")
    return int.from_bytes(data[:32], "big"), int.from_bytes(data[32:], "big")

def pubkey_to_bytes(Q):
    # (x, y) -> 33 octets : préfixe 02 (y pair) ou 03 (y impair), puis x
    x, y = Q
    prefixe = b"\x02" if y % 2 == 0 else b"\x03"
    return prefixe + x.to_bytes(32, "big")

def pubkey_from_bytes(data):
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("clé publique compressée invalide")
    x = int.from_bytes(data[1:], "big")
    if x >= p:
        raise ValueError("x hors du corps")
    y2 = (x * x * x + b) % p
    y = pow(y2, (p + 1) // 4, p)          # racine carrée mod p (p % 4 == 3)
    if y * y % p != y2:
        raise ValueError("x n'est pas sur la courbe")
    if y % 2 != data[0] % 2:              # choisir le bon des deux y
        y = p - y
    return (x, y)

# ---------- Enveloppes : sign/verify en octets ----------

def sign_bytes(d, msg, k=None):
    return sig_to_bytes(sign(d, msg, k))

def verify_bytes(pk, msg, sig):
    try:
        Q = pubkey_from_bytes(pk)
        return verify(Q, msg, sig_from_bytes(sig))
    except ValueError:
        return False