# Paramètres officiels (SEC 2)
p = 2**256 - 2**32 - 977
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
from crypto.modmath import inv_mod
def is_on_curve(P):
    if P is None:          # le point à l'infini O
        return True
    x, y = P
    return (y*y - x*x*x - 7) % p == 0

a, b = 0, 7          # secp256k1 : y² = x³ + 7
def point_add(P, Q):
    # O est le zéro : O + Q = Q
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q

    # points opposés : P + (-P) = O
    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    if P == Q:      # tangente
        lam = (3*x1*x1 + a) * inv_mod(2*y1, p) % p
    else:           # corde
        lam = (y2 - y1) * inv_mod(x2 - x1, p) % p

    x3 = (lam*lam - x1 - x2) % p
    y3 = (lam*(x1 - x3) - y1) % p
    return (x3, y3)


def scalar_mult(k, P):
    resultat = None          # O, le zéro
    while k > 0:
        if k % 2 == 1:       # bit à 1 : on ajoute
            resultat = point_add(resultat, P)
        P = point_add(P, P)  # on double
        k = k // 2           # bit suivant
    return resultat