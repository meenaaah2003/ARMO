"""Réduction de base LLL pour les petits réseaux HNP (Membre 5).

On s'appuie sur l'implémentation exacte de SymPy (arithmétique entière), plus
rapide que le calcul rationnel naïf de Gram-Schmidt pour des entrées de 256 bits.
"""
from __future__ import annotations

from fractions import Fraction
from sympy import Matrix


def lll_reduce(basis, delta=Fraction(3, 4)):
    """Réduit une base entière par LLL (delta = 3/4 par défaut).

    La base est une liste de vecteurs lignes de même longueur.  La fonction
    ne modifie pas l'entrée et retourne une nouvelle base de listes d'entiers.
    """
    if delta <= Fraction(1, 4) or delta > 1:
        raise ValueError("delta doit être dans ]1/4, 1]")
    B = [[int(x) for x in row] for row in basis]
    if not B:
        return []
    if len({len(row) for row in B}) != 1:
        raise ValueError("tous les vecteurs doivent avoir la même longueur")
    reduced = Matrix(B).lll(delta=delta)
    return [[int(x) for x in row] for row in reduced.tolist()]


def shortest_vector(basis):
    """Vecteur de plus petite norme dans la base LLL réduite."""
    reduced = lll_reduce(basis)
    return min(reduced, key=lambda row: sum(x * x for x in row))
