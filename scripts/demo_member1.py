"""Démonstration de la partie MEMBRE 1 : courbes, cofacteur, ECDLP.  Lancer : python scripts/demo_member1.py"""
import sys, os, time, hashlib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from crypto.weierstrass import SECP256K1 as C
from crypto.edwards import ED25519 as E
from crypto.ecdlp import find_toy_curve, bsgs, pollard_rho

print("=== 1. secp256k1 (Weierstrass : y^2 = x^3 + 7) ===")
print("G est sur la courbe :", C.is_on_curve(C.G))
print("2G =", 2 * C.G)
print("n*G = O ?", (C.n * C.G).is_infinity)
print("encodage compressé de G :", C.encode_point(C.G).hex())

print("\n=== 2. Ed25519 (Edwards tordue : -x^2 + y^2 = 1 + d x^2 y^2) ===")
sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
h = hashlib.sha512(sk).digest()
a = bytearray(h[:32]); a[0] &= 248; a[31] &= 127; a[31] |= 64
A = E.mul_base(int.from_bytes(a, "little"))
print("clé publique (vecteur RFC 8032 n°1) :", E.encode_point(A).hex())
print("l*B = identité ?", E.is_identity(E.scalar_mult(E.l, E.B)))

print("\n=== 3. Cofacteur h = 8 et sous-groupes de petit ordre ===")
for order in (2, 4, 8):
    T = E.find_torsion_point(order)
    print(f"point de torsion d'ordre {order} : {order}*T = identité ? {E.is_identity(E.scalar_mult(order, T))}")
T8 = E.find_torsion_point(8)
print("B + T8 est dans le sous-groupe premier ? ", E.is_in_prime_subgroup(E.B + T8), "(non -> d'où le contrôle du cofacteur)")

print("\n=== 4. ECDLP sur courbes jouets : coût ~ racine de n ===")
print(f"{'bits(p)':>7} {'n':>10} {'BSGS (ops)':>12} {'Rho (ops)':>11} {'sqrt(n)':>9}")
for bits in (14, 16, 18, 20):
    c = find_toy_curve(bits, seed=1)
    k = c.n * 2 // 3
    Q = k * c.G
    kb, sb = bsgs(c, c.G, Q, c.n)
    kr, sr = pollard_rho(c, c.G, Q, c.n, seed=1)
    assert kb == k and kr * c.G == Q
    print(f"{bits:>7} {c.n:>10} {sb:>12} {sr:>11} {int(c.n ** 0.5):>9}")
print("\nSur secp256k1, il faudrait ~ 2^128 opérations : ECDLP infaisable.")
