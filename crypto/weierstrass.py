"""
weierstrass.py - Courbes de Weierstrass courtes  y^2 = x^3 + a*x + b  sur F_p (MEMBRE 1)

Utilisé par ECDSA (secp256k1 pour la blockchain, P-256 pour les vecteurs RFC 6979).

Deux implémentations de la loi de groupe :
  * affine      : add / double avec une inversion modulaire par opération (lisible,
                  c'est celle qu'on démontre dans le rapport) ;
  * jacobienne  : (X, Y, Z) <-> (X/Z^2, Y/Z^3), une seule inversion à la fin
                  (beaucoup plus rapide, utilisée par défaut dans scalar_mult).

API principale :
    curve = SECP256K1
    G = curve.G ; P = k * G ; Q = P + G ; -P
    curve.is_on_curve(P) ; curve.encode_point(P) ; curve.decode_point(b)
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional

from .modarith import inv_mod, sqrt_mod, int_to_bytes_be, int_from_bytes_be


# ----------------------------------------------------------------------
# Point (coordonnées affines). Le point à l'infini O est (None, None).
# ----------------------------------------------------------------------
class Point:
    __slots__ = ("x", "y", "curve")

    def __init__(self, x: Optional[int], y: Optional[int], curve: "WeierstrassCurve"):
        self.x, self.y, self.curve = x, y, curve

    @property
    def is_infinity(self) -> bool:
        return self.x is None

    def __add__(self, other: "Point") -> "Point":
        return self.curve.add(self, other)

    def __neg__(self) -> "Point":
        return self.curve.neg(self)

    def __sub__(self, other: "Point") -> "Point":
        return self.curve.add(self, self.curve.neg(other))

    def __mul__(self, k: int) -> "Point":
        return self.curve.scalar_mult(k, self)

    __rmul__ = __mul__

    def __eq__(self, other) -> bool:
        return (isinstance(other, Point) and self.x == other.x and self.y == other.y
                and self.curve.name == other.curve.name)

    def __hash__(self) -> int:
        return hash((self.x, self.y))

    def __repr__(self) -> str:
        if self.is_infinity:
            return "Point(O)"
        return f"Point(x=0x{self.x:x}, y=0x{self.y:x})"


# ----------------------------------------------------------------------
# Courbe
# ----------------------------------------------------------------------
class WeierstrassCurve:
    """y^2 = x^3 + a x + b sur F_p, point de base G d'ordre premier n, cofacteur h."""

    def __init__(self, name: str, p: int, a: int, b: int, Gx: int, Gy: int, n: int, h: int = 1):
        self.name, self.p, self.a, self.b, self.n, self.h = name, p, a % p, b % p, n, h
        self.byte_len = (p.bit_length() + 7) // 8
        self.infinity = Point(None, None, self)
        self.G = Point(Gx, Gy, self)

    # ---- propriétés de base ----
    def is_on_curve(self, P: Point) -> bool:
        if P.is_infinity:
            return True
        p = self.p
        return (P.y * P.y - (P.x * P.x * P.x + self.a * P.x + self.b)) % p == 0

    def neg(self, P: Point) -> Point:
        if P.is_infinity:
            return P
        return Point(P.x, (-P.y) % self.p, self)

    # ---- loi de groupe AFFINE ----
    def add(self, P: Point, Q: Point) -> Point:
        """P + Q (formules affines, tous les cas particuliers traités)."""
        if P.is_infinity:
            return Q
        if Q.is_infinity:
            return P
        p = self.p
        if P.x == Q.x:
            if (P.y + Q.y) % p == 0:      # Q = -P  ->  P + Q = O
                return self.infinity
            return self.double(P)          # P = Q
        lam = ((Q.y - P.y) * inv_mod(Q.x - P.x, p)) % p
        x3 = (lam * lam - P.x - Q.x) % p
        y3 = (lam * (P.x - x3) - P.y) % p
        return Point(x3, y3, self)

    def double(self, P: Point) -> Point:
        """2P (formule de la tangente)."""
        if P.is_infinity or P.y == 0:      # y = 0 : point d'ordre 2
            return self.infinity
        p = self.p
        lam = ((3 * P.x * P.x + self.a) * inv_mod(2 * P.y, p)) % p
        x3 = (lam * lam - 2 * P.x) % p
        y3 = (lam * (P.x - x3) - P.y) % p
        return Point(x3, y3, self)

    # ---- loi de groupe JACOBIENNE (interne, rapide) ----
    # Un point jacobien est un triplet (X, Y, Z) ; Z = 0  <=>  point à l'infini.
    def _to_jac(self, P: Point):
        return (0, 1, 0) if P.is_infinity else (P.x, P.y, 1)

    def _from_jac(self, J) -> Point:
        X, Y, Z = J
        if Z == 0:
            return self.infinity
        zi = inv_mod(Z, self.p)
        zi2 = (zi * zi) % self.p
        return Point((X * zi2) % self.p, (Y * zi2 * zi) % self.p, self)

    def _jac_double(self, J):
        X, Y, Z = J
        p = self.p
        if Z == 0 or Y == 0:
            return (0, 1, 0)
        Y2 = (Y * Y) % p
        S = (4 * X * Y2) % p
        M = (3 * X * X + self.a * pow(Z, 4, p)) % p
        X3 = (M * M - 2 * S) % p
        Y3 = (M * (S - X3) - 8 * Y2 * Y2) % p
        Z3 = (2 * Y * Z) % p
        return (X3, Y3, Z3)

    def _jac_add(self, J1, J2):
        X1, Y1, Z1 = J1
        X2, Y2, Z2 = J2
        p = self.p
        if Z1 == 0:
            return J2
        if Z2 == 0:
            return J1
        Z1s, Z2s = (Z1 * Z1) % p, (Z2 * Z2) % p
        U1, U2 = (X1 * Z2s) % p, (X2 * Z1s) % p
        S1, S2 = (Y1 * Z2s * Z2) % p, (Y2 * Z1s * Z1) % p
        if U1 == U2:
            if S1 != S2:
                return (0, 1, 0)           # P + (-P) = O
            return self._jac_double(J1)    # P + P
        H, R = (U2 - U1) % p, (S2 - S1) % p
        H2 = (H * H) % p
        H3 = (H * H2) % p
        U1H2 = (U1 * H2) % p
        X3 = (R * R - H3 - 2 * U1H2) % p
        Y3 = (R * (U1H2 - X3) - S1 * H3) % p
        Z3 = (H * Z1 * Z2) % p
        return (X3, Y3, Z3)

    # ---- multiplication scalaire ----
    def scalar_mult(self, k: int, P: Point, method: str = "jacobian") -> Point:
        """k * P.

        method = "jacobian" (défaut, rapide) | "affine" | "ladder" (échelle de Montgomery).
        k négatif accepté (k*P = (-k)*(-P)). k n'est PAS réduit modulo n ici.
        """
        if k < 0:
            return self.scalar_mult(-k, self.neg(P), method)
        if k == 0 or P.is_infinity:
            return self.infinity
        if method == "affine":
            return self._mult_affine(k, P)
        if method == "ladder":
            return self._mult_ladder(k, P)
        # double-and-add en jacobien, de gauche à droite
        base = self._to_jac(P)
        R = (0, 1, 0)
        for bit in bin(k)[2:]:
            R = self._jac_double(R)
            if bit == "1":
                R = self._jac_add(R, base)
        return self._from_jac(R)

    def _mult_affine(self, k: int, P: Point) -> Point:
        R = self.infinity
        for bit in bin(k)[2:]:
            R = self.double(R)
            if bit == "1":
                R = self.add(R, P)
        return R

    def _mult_ladder(self, k: int, P: Point) -> Point:
        """Échelle de Montgomery : même séquence d'opérations quel que soit le bit.

        NB : en Python ce n'est PAS réellement à temps constant (les grands entiers
        ne le sont pas) ; on l'implémente pour illustrer la contre-mesure aux
        attaques par canaux auxiliaires (discussion du rapport, membre 5).
        """
        R0, R1 = (0, 1, 0), self._to_jac(P)
        for bit in bin(k)[2:]:
            if bit == "1":
                R0, R1 = self._jac_add(R0, R1), self._jac_double(R1)
            else:
                R0, R1 = self._jac_double(R0), self._jac_add(R0, R1)
        return self._from_jac(R0)

    def mul_base(self, k: int) -> Point:
        """k * G."""
        return self.scalar_mult(k, self.G)

    def double_scalar_mult(self, u1: int, P1: Point, u2: int, P2: Point) -> Point:
        """u1*P1 + u2*P2 (utile pour la vérification ECDSA : u1*G + u2*Q)."""
        return self.add(self.scalar_mult(u1, P1), self.scalar_mult(u2, P2))

    # ---- encodage SEC1 compressé (33 octets pour secp256k1) ----
    def encode_point(self, P: Point) -> bytes:
        if P.is_infinity:
            return b"\x00"
        prefix = b"\x03" if P.y & 1 else b"\x02"
        return prefix + int_to_bytes_be(P.x, self.byte_len)

    def decode_point(self, data: bytes) -> Point:
        """Décode un point compressé (33 o) ou non compressé (65 o, préfixe 0x04)."""
        if data == b"\x00":
            return self.infinity
        L = self.byte_len
        if len(data) == 1 + 2 * L and data[0] == 4:
            P = Point(int_from_bytes_be(data[1:1 + L]), int_from_bytes_be(data[1 + L:]), self)
        elif len(data) == 1 + L and data[0] in (2, 3):
            x = int_from_bytes_be(data[1:])
            if x >= self.p:
                raise ValueError("coordonnée x hors du corps")
            rhs = (x * x * x + self.a * x + self.b) % self.p
            y = sqrt_mod(rhs, self.p)      # ValueError si x n'est pas sur la courbe
            if (y & 1) != (data[0] & 1):
                y = self.p - y
            P = Point(x, y, self)
        else:
            raise ValueError("encodage de point invalide")
        if not self.is_on_curve(P):
            raise ValueError("le point n'est pas sur la courbe")
        return P

    def __repr__(self) -> str:
        return f"WeierstrassCurve({self.name})"


# ----------------------------------------------------------------------
# Courbes standard
# ----------------------------------------------------------------------
SECP256K1 = WeierstrassCurve(
    name="secp256k1",
    p=2**256 - 2**32 - 977,
    a=0,
    b=7,
    Gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    Gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
# NIST P-256 : fournie pour les vecteurs de test de la RFC 6979 (annexe A.2.5)
P256 = WeierstrassCurve(
    name="P-256",
    p=_P256_P,
    a=_P256_P - 3,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    Gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    Gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)
