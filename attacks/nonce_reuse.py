"""
nonce_reuse.py - Récupération de la clé privée ECDSA si le nonce k est réutilisé (MEMBRE 5)

Deux signatures (r, s1) et (r, s2) sur z1, z2 avec le même k :
    k = (z1 - z2) / (s1 - s2) mod n      puis      d = (s1*k - z1) / r mod n
"""


def recover_private_key(r, s1, z1, s2, z2, n):
    raise NotImplementedError("membre 5")
