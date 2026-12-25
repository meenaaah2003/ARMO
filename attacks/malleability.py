"""Malléabilité ECDSA : (r, s) -> (r, n - s) et contre-mesure low-s (Membre 5)."""
from __future__ import annotations


def flip_s(r, s, n):
    """Retourne la signature jumelle (r, n-s), valide sans low-s."""
    if not (1 <= r < n and 1 <= s < n):
        raise ValueError("r et s doivent être dans [1, n-1]")
    return r, n - s


def is_high_s(s, n):
    """Vrai si s est la forme haute (au-dessus de n/2)."""
    return s > n // 2
