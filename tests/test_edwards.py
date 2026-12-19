import hashlib
import random
import pytest
from crypto.edwards import ED25519

E = ED25519
B = E.B

BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960


def clamp(h32: bytes) -> int:
    a = bytearray(h32)
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def test_base_point():
    x, y = B.affine()
    assert (x, y) == (BX, BY)
    assert E.is_on_curve(B)
    assert E.is_identity(E.scalar_mult(E.l, B))       # l*B = identité
    assert not E.is_identity(E.scalar_mult(E.l - 1, B))


def test_curve_constants():
    # d n'est pas un carré et -1 en est un  =>  formules d'addition complètes
    from crypto.modarith import legendre
    assert legendre(E.d, E.p) == -1
    assert legendre(E.p - 1, E.p) == 1


def test_identity_and_axioms():
    rng = random.Random(7)
    P, Q, R = [E.mul_base(rng.randrange(1, E.l)) for _ in range(3)]
    assert P + E.identity == P                      # neutre (0, 1)
    assert (P + (-P)) == E.identity                 # inverse
    assert P + Q == Q + P
    assert (P + Q) + R == P + (Q + R)
    assert E.is_on_curve(P + Q)


def test_unified_formula_no_special_case():
    # la même formule sert pour P+P, P+(-P), P+O : aucune branche spéciale
    P = E.mul_base(12345)
    assert E.add(P, P) == E.double(P)
    assert E.add(P, E.neg(P)) == E.identity
    assert E.add(P, E.identity) == P
    assert E.add(E.identity, E.identity) == E.identity


def test_affine_matches_extended():
    rng = random.Random(8)
    for _ in range(5):
        P, Q = E.mul_base(rng.randrange(1, E.l)), E.mul_base(rng.randrange(1, E.l))
        ax = E.add_affine(P.affine(), Q.affine())
        assert ax == (P + Q).affine()
        assert E.add_affine(P.affine(), P.affine()) == E.double(P).affine()


def test_scalar_mult_methods():
    rng = random.Random(9)
    for _ in range(4):
        k = rng.randrange(1, E.l)
        assert E.scalar_mult(k, B) == E.scalar_mult(k, B, "ladder")
    a, b = 111111, 222222
    assert E.mul_base(a) + E.mul_base(b) == E.mul_base(a + b)
    assert E.scalar_mult(0, B) == E.identity


def test_encoding_roundtrip():
    rng = random.Random(10)
    for _ in range(10):
        P = E.mul_base(rng.randrange(1, E.l))
        enc = E.encode_point(P)
        assert len(enc) == 32
        assert E.decode_point(enc) == P


def test_decode_rejects_invalid():
    with pytest.raises(ValueError):
        E.decode_point(b"\x00" * 31)
    # y >= p
    with pytest.raises(ValueError):
        E.decode_point((E.p).to_bytes(32, "little"))


# Vecteurs RFC 8032 section 7.1 : clé privée -> clé publique (utilise scalar_mult + encodage)
@pytest.mark.parametrize("sk,pk", [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
])
def test_rfc8032_public_keys(sk, pk):
    h = hashlib.sha512(bytes.fromhex(sk)).digest()
    a = clamp(h[:32])
    assert E.encode_point(E.mul_base(a)).hex() == pk


def test_cofactor_and_torsion():
    assert E.h == 8
    for order in (1, 2, 4, 8):
        T = E.find_torsion_point(order)
        assert E.point_order_small(T) == order
        assert E.is_small_order(T)
        assert E.is_on_curve(T)
    T8 = E.find_torsion_point(8)
    assert E.is_identity(E.scalar_mult(8, T8))
    assert not E.is_in_prime_subgroup(T8)               # un point de torsion n'est pas dans <B>
    assert E.is_in_prime_subgroup(B)
    # B + T n'est plus dans le sous-groupe premier (base de l'attaque "cofacteur")
    assert not E.is_in_prime_subgroup(B + T8)
    assert E.scalar_mult(8, B + T8) == E.scalar_mult(8, B)
