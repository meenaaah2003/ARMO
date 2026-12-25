"""Récupération de la clé privée ECDSA si le nonce k est réutilisé (Membre 5).

Deux signatures (r, s1) et (r, s2) sur z1, z2 avec le même k vérifient
    k = (z1 - z2) / (s1 - s2) mod n
    d = (s1*k - z1) / r mod n

Une signature low-s peut avoir remplacé s par n-s.  On essaie donc les
quatre choix de signes et on valide le candidat sur les deux signatures.
"""
from __future__ import annotations

from crypto.ecdsa import SECP256K1
from crypto.modarith import inv_mod
from crypto.weierstrass import Point


def _as_point(curve, public_key):
    if isinstance(public_key, Point):
        return public_key
    return Point(public_key[0], public_key[1], curve)


def _signature_matches(curve, d, r, z, s, n):
    """Vérifie (r, s) contre d, en acceptant s ou n-s (signature low-s)."""
    for signe in (1, -1):
        s_orig = signe * s % n
        if s_orig == 0:
            continue
        k = (z + r * d) * inv_mod(s_orig, n) % n
        if k == 0:
            continue
        R = curve.scalar_mult(k, curve.G)
        if not R.is_infinity and R.x % n == r:
            return True
    return False


def recover_private_key(r, s1, z1, s2, z2, n,
                        public_key=None, curve=SECP256K1):
    """Retourne d si les deux signatures partagent le même nonce, sinon None.

    ``public_key`` est optionnel mais recommandé : il permet de confirmer le
    candidat.  Sans clé publique, le candidat est validé sur les deux
    signatures.
    """
    curve = SECP256K1 if curve is None else curve
    if not all(isinstance(x, int) for x in (r, s1, z1, s2, z2, n)):
        raise TypeError("les paramètres doivent être des entiers")
    if n <= 1 or not (1 <= r < n) or not (1 <= s1 < n) or not (1 <= s2 < n):
        return None

    Q = _as_point(curve, public_key) if public_key is not None else None
    if Q is not None and (Q.is_infinity or not curve.is_on_curve(Q)):
        return None

    for signe1 in (1, -1):
        for signe2 in (1, -1):
            s1_orig = signe1 * s1 % n
            s2_orig = signe2 * s2 % n
            denom = (s1_orig - s2_orig) % n
            if denom == 0:
                continue
            k = (z1 - z2) * inv_mod(denom, n) % n
            if k == 0:
                continue
            d = (s1_orig * k - z1) * inv_mod(r, n) % n
            if not 1 <= d < n:
                continue
            if Q is not None and curve.scalar_mult(d, curve.G) != Q:
                continue
            if (_signature_matches(curve, d, r, z1, s1, n)
                    and _signature_matches(curve, d, r, z2, s2, n)):
                return d
    return None
