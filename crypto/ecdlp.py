"""
ecdlp.py - Problème du logarithme discret sur courbe elliptique (ECDLP) (MEMBRE 1)

Données : P (ordre premier n) et Q = k*P.  Trouver k.

Algorithmes génériques implémentés (coût ~ sqrt(n) opérations de groupe) :
  * brute_force  : O(n)
  * bsgs         : Baby-Step Giant-Step, O(sqrt(n)) temps ET mémoire
  * pollard_rho  : rho de Pollard (Floyd), O(sqrt(n)) temps, mémoire O(1)

Ils ne sont praticables que sur des courbes JOUETS (n ~ 2^16 .. 2^28) : sur secp256k1
(n ~ 2^256) il faudrait ~2^128 opérations, d'où la sécurité d'ECDSA/EdDSA.
find_toy_curve() construit une courbe de Weierstrass jouet d'ordre quasi premier.
"""
from __future__ import annotations
import random
from math import isqrt

from .modarith import inv_mod, next_prime, factorize_small
from .weierstrass import WeierstrassCurve, Point


# ----------------------------------------------------------------------
# Courbes jouets
# ----------------------------------------------------------------------
def count_points(p: int, a: int, b: int) -> int:
    """Nombre de points de y^2 = x^3 + a x + b sur F_p, par énumération (p <= ~2^23)."""
    squares = bytearray(p)
    for y in range(p):
        squares[(y * y) % p] = 1
    n = 1  # point à l'infini
    for x in range(p):
        rhs = (x * x * x + a * x + b) % p
        if rhs == 0:
            n += 1
        elif squares[rhs]:
            n += 2
    return n


def find_toy_curve(bits: int, seed: int = 0, max_cofactor: int = 8) -> WeierstrassCurve:
    """Courbe jouet dont le groupe possède un sous-groupe d'ordre PREMIER q ~ 2^bits.

    La courbe retournée a G d'ordre q (premier), n = q et h = N/q <= max_cofactor.
    Déterministe pour un `seed` donné.
    """
    if not 8 <= bits <= 23:
        raise ValueError("bits doit être entre 8 et 23")
    rng = random.Random(seed)
    while True:
        p = next_prime(rng.getrandbits(bits) | (1 << (bits - 1)) | 1)
        if p < 5:
            continue
        a, b = rng.randrange(1, p), rng.randrange(1, p)
        if (4 * a ** 3 + 27 * b * b) % p == 0:
            continue
        N = count_points(p, a, b)
        q = max(factorize_small(N))
        if N // q > max_cofactor or q < 100:
            continue
        curve = WeierstrassCurve(f"toy{bits}", p, a, b, 0, 0, q, N // q)
        for _ in range(200):
            x = rng.randrange(p)
            rhs = (x ** 3 + a * x + b) % p
            try:
                from .modarith import sqrt_mod
                y = sqrt_mod(rhs, p)
            except ValueError:
                continue
            G = (N // q) * Point(x, y, curve)
            if not G.is_infinity:
                curve.G = G
                return curve


# ----------------------------------------------------------------------
# Algorithmes de logarithme discret
# ----------------------------------------------------------------------
def brute_force(curve: WeierstrassCurve, P: Point, Q: Point, order: int):
    """Essaie k = 0, 1, 2, ... Retourne (k, nombre_d_opérations)."""
    R = curve.infinity
    for k in range(order):
        if R == Q:
            return k, k + 1
        R = R + P
    return None, order


def bsgs(curve: WeierstrassCurve, P: Point, Q: Point, order: int):
    """Baby-Step Giant-Step. Retourne (k, nombre_d_opérations) avec k*P = Q (ou (None, ..)).

    On écrit k = i*m + j avec m = ceil(sqrt(n)), 0 <= j < m.
      * baby steps  : table { j*P : j }                 (m entrées)
      * giant steps : Q - i*(m*P), jusqu'à tomber dans la table.
    """
    m = isqrt(order) + 1
    table = {}
    R = curve.infinity
    for j in range(m):
        table.setdefault(R, j)
        R = R + P
    step = -(m * P)
    gamma = Q
    for i in range(m + 1):
        if gamma in table:
            return (i * m + table[gamma]) % order, m + i
        gamma = gamma + step
    return None, 2 * m


def pollard_rho(curve: WeierstrassCurve, P: Point, Q: Point, order: int, seed: int = 0):
    """Rho de Pollard (cycle de Floyd). Retourne (k, nombre_d_opérations).

    On suit la marche pseudo-aléatoire X_i = a_i*P + b_i*Q, définie par trois classes
    (selon x mod 3). Quand X_i = X_2i :  (a_i - a_2i) P = (b_2i - b_i) Q
    d'où  k = (a_i - a_2i) / (b_2i - b_i) mod n  (n premier).
    """
    n = order
    if Q.is_infinity:
        return 0, 0
    rng = random.Random(seed)
    total = 0

    def step(X, a, b):
        part = 0 if X.is_infinity else X.x % 3
        if part == 0:
            return X + P, (a + 1) % n, b
        if part == 1:
            return X + X, (2 * a) % n, (2 * b) % n
        return X + Q, a, (b + 1) % n

    for _ in range(100):                       # redémarrages en cas d'échec
        a0, b0 = rng.randrange(n), rng.randrange(n)
        X0 = a0 * P + b0 * Q
        t, th = (X0, a0, b0), (X0, a0, b0)
        while True:
            t = step(*t)
            th = step(*step(*th))
            total += 3
            if t[0] == th[0]:
                break
        db = (th[2] - t[2]) % n
        if db == 0:
            continue                           # collision inutile : on relance
        k = ((t[1] - th[1]) * inv_mod(db, n)) % n
        if k * P == Q:
            return k, total
    return None, total
