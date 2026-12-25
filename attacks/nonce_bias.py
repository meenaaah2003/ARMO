"""Attaque sur nonces ECDSA biaisés (Hidden Number Problem, Membre 5).

On suppose que les nonces sont petits : k_i < 2^(qlen - b), donc b bits de
poids fort sont connus nuls.  Avec

    s_i k_i = z_i + r_i d (mod n)

on pose a_i = r_i / s_i et b_i = z_i / s_i (mod n), d'où
    a_i d + b_i = k_i (mod n),  avec |k_i| < B = 2^(qlen - b).

Le réseau HNP est construit par plongement de Kannan, puis réduit par LLL.
"""
from __future__ import annotations

import random

from attacks.lll import lll_reduce
from crypto.ecdsa import SECP256K1, hash_message, sign
from crypto.modarith import inv_mod
from crypto.weierstrass import Point


def collect_biased_signatures(d, count, known_zero_bits, seed=0,
                               prefix=b"biased", curve=SECP256K1):
    """Produit ``count`` signatures vulnérables (nonces à poids fort nuls).

    Retourne une liste de triplets (r, s, z).  Le mode low_s=False est
    volontaire : l'attaque HNP standard porte sur la valeur brute de s.
    """
    n = curve.n
    qlen = n.bit_length()
    if not 1 <= known_zero_bits < qlen:
        raise ValueError("known_zero_bits hors de [1, qlen-1]")
    bound = 1 << (qlen - known_zero_bits)
    rng = random.Random(seed)
    signatures = []
    for i in range(count):
        message = prefix + b"-" + str(i).encode()
        k = rng.randrange(1, bound)
        r, s = sign(d, message, k=k, low_s=False, curve=curve)
        signatures.append((r, s, hash_message(message, curve=curve)))
    return signatures


def _as_point(curve, public_key):
    if isinstance(public_key, Point):
        return public_key
    return Point(public_key[0], public_key[1], curve)


def _candidate_matches(curve, d, signatures, bound):
    """Vérifie que tous les k_i = (z_i + r_i d)/s_i sont petits et cohérents."""
    n = curve.n
    for r, s, z in signatures:
        k = (z + r * d) * inv_mod(s, n) % n
        if not 1 <= k < bound:
            return False
        R = curve.scalar_mult(k, curve.G)
        if R.is_infinity or R.x % n != r:
            return False
    return True


def recover_private_key(signatures, n=None, known_zero_bits=16,
                        public_key=None, curve=SECP256K1):
    """Récupère d à partir de signatures ECDSA dont les nonces ont b bits nuls.

    ``signatures`` est une liste de (r, s, z).  Retourne d, ou None si aucun
    candidat valide n'apparaît dans la base réduite.
    """
    curve = SECP256K1 if curve is None else curve
    n = curve.n if n is None else n
    qlen = n.bit_length()
    if not 1 <= known_zero_bits < qlen:
        raise ValueError("known_zero_bits hors de [1, qlen-1]")
    if len(signatures) < 2:
        return None

    B = 1 << (qlen - known_zero_bits)
    pairs = []
    for r, s, z in signatures:
        if not (1 <= r < n and 1 <= s < n):
            return None
        inv_s = inv_mod(s, n)
        pairs.append((r * inv_s % n, z * inv_s % n))

    m = len(pairs)
    N = n * n
    basis = []
    for i in range(m):
        row = [0] * (m + 2)
        row[i] = N
        basis.append(row)
    basis.append([n * a for a, _ in pairs] + [B, 0])
    basis.append([n * b for _, b in pairs] + [0, n * B])

    reduced = lll_reduce(basis)
    Q = _as_point(curve, public_key) if public_key is not None else None

    for row in reduced:
        C = row[-1]
        if C == 0 or C % (n * B) != 0:
            continue
        c = C // (n * B)
        if c % n == 0:
            continue
        D = row[-2]
        if D % B != 0:
            continue
        d = (D // B) * inv_mod(c % n, n) % n
        if not 1 <= d < n:
            continue
        if Q is not None and curve.scalar_mult(d, curve.G) != Q:
            continue
        if _candidate_matches(curve, d, signatures, B):
            return d
    return None
