"""Calcul de la racine d'un arbre de Merkle avec SHA-256."""
import hashlib


def merkle_root(hashes: list[bytes]) -> bytes:
    """Retourne la racine Merkle. Une feuille impaire est dupliquee."""
    if not hashes:
        return hashlib.sha256(b"").digest()
    level = list(hashes)
    if any(not isinstance(item, bytes) for item in level):
        raise TypeError("Chaque hash doit etre de type bytes")
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0]
