"""
edwards.py - Courbes d'Edwards tordues  -x^2 + y^2 = 1 + d x^2 y^2  sur F_p (MEMBRE 1)

Utilisé par EdDSA (Ed25519, RFC 8032).

Points forts à expliquer dans le rapport :
  * la formule d'addition est UNIFIÉE (elle sert aussi pour le doublement) et COMPLÈTE
    (aucun cas particulier : ni point à l'infini, ni P = Q, ni P = -P) car
    a = -1 est un carré modulo p et d n'en est pas un ;
  * le neutre est le point (0, 1) (et non un point "à l'infini") ;
  * cofacteur h = 8 : le groupe a pour ordre 8*l ; il contient des points de petit ordre.

Deux implémentations :
  * affine (formule du cours, pédagogique) : add_affine
  * coordonnées étendues (X, Y, Z, T) avec x = X/Z, y = Y/Z, T = XY/Z  (RFC 8032, section 5.1.4)
"""
from __future__ import annotations
import random
from typing import Optional

from .modarith import inv_mod, sqrt_mod, int_to_bytes_le, int_from_bytes_le


class EdPoint:
    """Point en coordonnées étendues (X, Y, Z, T)."""
    __slots__ = ("X", "Y", "Z", "T", "curve")

    def __init__(self, X: int, Y: int, Z: int, T: int, curve: "EdwardsCurve"):
        self.X, self.Y, self.Z, self.T, self.curve = X, Y, Z, T, curve

    def affine(self) -> tuple[int, int]:
        zi = inv_mod(self.Z, self.curve.p)
        return (self.X * zi) % self.curve.p, (self.Y * zi) % self.curve.p

    def __add__(self, other: "EdPoint") -> "EdPoint":
        return self.curve.add(self, other)

    def __neg__(self) -> "EdPoint":
        return self.curve.neg(self)

    def __sub__(self, other: "EdPoint") -> "EdPoint":
        return self.curve.add(self, self.curve.neg(other))

    def __mul__(self, k: int) -> "EdPoint":
        return self.curve.scalar_mult(k, self)

    __rmul__ = __mul__

    def __eq__(self, other) -> bool:
        if not isinstance(other, EdPoint):
            return False
        p = self.curve.p
        return ((self.X * other.Z - other.X * self.Z) % p == 0
                and (self.Y * other.Z - other.Y * self.Z) % p == 0)

    def __hash__(self) -> int:
        return hash(self.affine())

    def __repr__(self) -> str:
        x, y = self.affine()
        return f"EdPoint(x=0x{x:x}, y=0x{y:x})"


class EdwardsCurve:
    """-x^2 + y^2 = 1 + d x^2 y^2 (a = -1), point de base B d'ordre premier l, cofacteur h."""

    def __init__(self, name: str, p: int, d: int, l: int, h: int, By: int):
        self.name, self.p, self.d, self.l, self.h = name, p, d % p, l, h
        self.a = -1
        self.byte_len = (p.bit_length() + 7) // 8       # 32 pour Ed25519
        self.identity = EdPoint(0, 1, 1, 0, self)
        Bx = self.recover_x(By, 0)
        self.B = self.from_affine(Bx, By)

    # ---- conversions / tests ----
    def from_affine(self, x: int, y: int) -> EdPoint:
        return EdPoint(x % self.p, y % self.p, 1, (x * y) % self.p, self)

    def is_on_curve_affine(self, x: int, y: int) -> bool:
        p = self.p
        return (-x * x + y * y - 1 - self.d * x * x * y * y) % p == 0

    def is_on_curve(self, P: EdPoint) -> bool:
        x, y = P.affine()
        return self.is_on_curve_affine(x, y)

    def recover_x(self, y: int, sign: int) -> int:
        """x tel que -x^2 + y^2 = 1 + d x^2 y^2 avec x mod 2 = sign (RFC 8032, 5.1.3).

        x^2 = (y^2 - 1) / (d y^2 + 1). Lève ValueError si aucune solution.
        """
        p = self.p
        if y >= p:
            raise ValueError("y hors du corps")
        u = (y * y - 1) % p
        v = (self.d * y * y + 1) % p
        x = sqrt_mod((u * inv_mod(v, p)) % p, p)
        if x == 0 and sign == 1:
            raise ValueError("x = 0 avec bit de signe 1 : encodage invalide")
        if (x & 1) != sign:
            x = p - x
        return x

    # ---- loi de groupe AFFINE (formule unifiée, pédagogique) ----
    def add_affine(self, P: tuple[int, int], Q: tuple[int, int]) -> tuple[int, int]:
        """(x1,y1) + (x2,y2) :
              x3 = (x1 y2 + x2 y1) / (1 + d x1 x2 y1 y2)
              y3 = (y1 y2 + x1 x2) / (1 - d x1 x2 y1 y2)      (a = -1)
        Les dénominateurs ne s'annulent jamais -> aucun cas particulier."""
        p, d = self.p, self.d
        (x1, y1), (x2, y2) = P, Q
        t = (d * x1 * x2 * y1 * y2) % p
        x3 = ((x1 * y2 + x2 * y1) * inv_mod(1 + t, p)) % p
        y3 = ((y1 * y2 + x1 * x2) * inv_mod(1 - t, p)) % p
        return x3, y3

    # ---- loi de groupe en coordonnées ÉTENDUES (RFC 8032, 5.1.4) ----
    def add(self, P: EdPoint, Q: EdPoint) -> EdPoint:
        p = self.p
        A = ((P.Y - P.X) * (Q.Y - Q.X)) % p
        B = ((P.Y + P.X) * (Q.Y + Q.X)) % p
        C = (P.T * 2 * self.d * Q.T) % p
        D = (P.Z * 2 * Q.Z) % p
        E, F, G, H = B - A, D - C, D + C, B + A
        return EdPoint((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p, self)

    def double(self, P: EdPoint) -> EdPoint:
        p = self.p
        A = (P.X * P.X) % p
        B = (P.Y * P.Y) % p
        C = (2 * P.Z * P.Z) % p
        H = A + B
        E = H - (P.X + P.Y) ** 2
        G = A - B
        F = C + G
        return EdPoint((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p, self)

    def neg(self, P: EdPoint) -> EdPoint:
        return EdPoint((-P.X) % self.p, P.Y, P.Z, (-P.T) % self.p, self)

    # ---- multiplication scalaire ----
    def scalar_mult(self, k: int, P: EdPoint, method: str = "double_and_add") -> EdPoint:
        """k * P. k négatif accepté. k n'est PAS réduit modulo l (utile pour les points de torsion)."""
        if k < 0:
            return self.scalar_mult(-k, self.neg(P), method)
        if method == "ladder":
            R0, R1 = self.identity, P
            for bit in bin(k)[2:] if k else "":
                if bit == "1":
                    R0, R1 = self.add(R0, R1), self.double(R1)
                else:
                    R0, R1 = self.double(R0), self.add(R0, R1)
            return R0
        R = self.identity
        for bit in bin(k)[2:] if k else "":
            R = self.double(R)
            if bit == "1":
                R = self.add(R, P)
        return R

    def mul_base(self, k: int) -> EdPoint:
        """k * B."""
        return self.scalar_mult(k, self.B)

    # ---- encodage RFC 8032 (32 octets) ----
    def encode_point(self, P: EdPoint) -> bytes:
        """y en little-endian sur 255 bits ; le bit de poids fort de l'octet 31 = parité de x."""
        x, y = P.affine()
        return int_to_bytes_le(y | ((x & 1) << 255), self.byte_len)

    def decode_point(self, data: bytes) -> EdPoint:
        """Décodage RFC 8032 5.1.3. Lève ValueError si l'encodage est invalide."""
        if len(data) != self.byte_len:
            raise ValueError("longueur invalide")
        v = int_from_bytes_le(data)
        sign, y = v >> 255, v & ((1 << 255) - 1)
        x = self.recover_x(y, sign)
        return self.from_affine(x, y)

    # ---- cofacteur et sous-groupes de petit ordre ----
    def is_identity(self, P: EdPoint) -> bool:
        return P == self.identity

    def is_in_prime_subgroup(self, P: EdPoint) -> bool:
        """P appartient au sous-groupe d'ordre premier l  <=>  l * P = identité."""
        return self.is_identity(self.scalar_mult(self.l, P))

    def is_small_order(self, P: EdPoint) -> bool:
        """P est de petit ordre (divise le cofacteur h)  <=>  h * P = identité."""
        return self.is_identity(self.scalar_mult(self.h, P))

    def point_order_small(self, P: EdPoint) -> Optional[int]:
        """Ordre de P s'il divise 8 (1, 2, 4 ou 8), sinon None."""
        for m in (1, 2, 4, 8):
            if self.is_identity(self.scalar_mult(m, P)):
                return m
        return None

    def find_torsion_point(self, order: int, seed: int = 0) -> EdPoint:
        """Un point d'ordre exactement `order` (1, 2, 4 ou 8).

        Idée : si P est un point quelconque, l*P est dans le sous-groupe de torsion
        (d'ordre h = 8), car le groupe entier a pour ordre h*l.
        """
        rng = random.Random(seed)
        while True:
            y = rng.randrange(2, self.p)
            try:
                P = self.from_affine(self.recover_x(y, rng.randrange(2)), y)
            except ValueError:
                continue
            T = self.scalar_mult(self.l, P)
            # T est d'ordre 8 avec probabilité 1/2 ; on en déduit les ordres 4, 2, 1
            if self.point_order_small(T) == 8:
                return self.scalar_mult(8 // order, T)

    def __repr__(self) -> str:
        return f"EdwardsCurve({self.name})"


_ED_P = 2**255 - 19
ED25519 = EdwardsCurve(
    name="Ed25519",
    p=_ED_P,
    d=(-121665 * inv_mod(121666, _ED_P)) % _ED_P,
    l=2**252 + 27742317777372353535851937790883648493,
    h=8,
    By=(4 * inv_mod(5, _ED_P)) % _ED_P,
)
