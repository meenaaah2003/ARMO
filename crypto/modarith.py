"""
modarith.py - Arithmétique modulaire (MEMBRE 1)

Briques de base utilisées par TOUTES les autres couches (ECDSA, EdDSA, attaques) :
    egcd, inv_mod, legendre, sqrt_mod, is_probable_prime,
    conversions entier <-> octets (big-endian pour ECDSA, little-endian pour EdDSA).

Remarque : Python gère nativement les grands entiers, donc aucune bibliothèque
externe n'est nécessaire pour les calculs modulo p ou modulo n.
"""
from __future__ import annotations
import random


# ----------------------------------------------------------------------
# Euclide étendu et inverse modulaire
# ----------------------------------------------------------------------
def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Algorithme d'Euclide étendu (itératif).

    Retourne (g, x, y) tels que a*x + b*y = g = pgcd(a, b).
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r < 0:
        old_r, old_s, old_t = -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def inv_mod(a: int, m: int) -> int:
    """Inverse de a modulo m (a * inv_mod(a, m) = 1 mod m).

    Exige m > 1 et lève ValueError si a n'est pas inversible (pgcd != 1).
    """
    if not isinstance(m, int) or isinstance(m, bool) or m <= 1:
        raise ValueError("m doit être un entier supérieur à 1")
    a %= m
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError(f"{a} n'est pas inversible modulo {m} (pgcd = {g})")
    return x % m


# ----------------------------------------------------------------------
# Résidus quadratiques et racine carrée modulaire
# ----------------------------------------------------------------------
def _validate_odd_modulus(p: int) -> None:
    """Vérifie la forme du module; les algorithmes supposent aussi p premier."""
    if not isinstance(p, int) or isinstance(p, bool) or p < 3 or p % 2 == 0:
        raise ValueError("p doit être un entier impair supérieur ou égal à 3")


def legendre(a: int, p: int) -> int:
    """Symbole de Legendre (a/p) pour p premier impair : 0, 1 ou -1 (critère d'Euler)."""
    _validate_odd_modulus(p)
    a %= p
    if a == 0:
        return 0
    ls = pow(a, (p - 1) // 2, p)
    return -1 if ls == p - 1 else ls


def sqrt_mod(a: int, p: int) -> int:
    """Une racine carrée de a modulo p (p premier impair).

    Lève ValueError si a n'est pas un résidu quadratique.
    La racine retournée est r ou p - r (l'autre est p - r).

    Trois cas selon p :
      * p = 3 mod 4 : r = a^((p+1)/4)                    (secp256k1)
      * p = 5 mod 8 : formule d'Atkin                    (Ed25519, p = 2^255 - 19)
      * p = 1 mod 8 : algorithme de Tonelli-Shanks (général)
    """
    _validate_odd_modulus(p)
    a %= p
    if a == 0:
        return 0
    if legendre(a, p) != 1:
        raise ValueError(f"{a} n'est pas un résidu quadratique modulo p")

    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)

    if p % 8 == 5:
        r = pow(a, (p + 3) // 8, p)
        if (r * r) % p != a:
            # multiplier par sqrt(-1) = 2^((p-1)/4)
            r = (r * pow(2, (p - 1) // 4, p)) % p
        return r

    # Tonelli-Shanks : p - 1 = q * 2^s avec q impair
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while legendre(z, p) != -1:  # un non-résidu quadratique
        z += 1
    m, c = s, pow(z, q, p)
    t, r = pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c = i, (b * b) % p
        t, r = (t * c) % p, (r * b) % p
    return r


# ----------------------------------------------------------------------
# Primalité (Miller-Rabin) - utile pour générer des courbes jouets
# ----------------------------------------------------------------------
_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(n: int, rounds: int = 20) -> bool:
    """Test de Miller-Rabin (déterministe pour n < 3.3e24 avec les bases ci-dessus)."""
    if n < 2:
        return False
    for sp in _SMALL_PRIMES:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    bases = list(_SMALL_PRIMES) + [random.randrange(2, n - 1) for _ in range(rounds)]
    for a in bases:
        a %= n
        if a < 2:
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n: int) -> int:
    """Plus petit nombre premier >= n."""
    n = max(n, 2)
    if n > 2 and n % 2 == 0:
        n += 1
    while not is_probable_prime(n):
        n += 2 if n > 2 else 1
    return n


def factorize_small(n: int) -> dict[int, int]:
    """Factorise un entier positif par divisions successives (pour les petits ordres)."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError("n doit être un entier positif")
    f: dict[int, int] = {}
    d = 2
    while d * d <= n:
        while n % d == 0:
            f[d] = f.get(d, 0) + 1
            n //= d
        d += 1 if d == 2 else 2
    if n > 1:
        f[n] = f.get(n, 0) + 1
    return f


# ----------------------------------------------------------------------
# Conversions entier <-> octets
# ----------------------------------------------------------------------
def int_to_bytes_be(x: int, length: int) -> bytes:
    """Entier -> octets big-endian (convention ECDSA / SEC1)."""
    return x.to_bytes(length, "big")


def int_from_bytes_be(b: bytes) -> int:
    return int.from_bytes(b, "big")


def int_to_bytes_le(x: int, length: int) -> bytes:
    """Entier -> octets little-endian (convention EdDSA / RFC 8032)."""
    return x.to_bytes(length, "little")


def int_from_bytes_le(b: bytes) -> int:
    return int.from_bytes(b, "little")
