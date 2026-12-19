import random
import pytest
from crypto.weierstrass import SECP256K1, P256, Point

C = SECP256K1
G = C.G

# Valeurs connues pour secp256k1
G2 = (0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
      0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A)
G3_X = 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9


@pytest.mark.parametrize("curve", [SECP256K1, P256])
def test_base_point_on_curve_and_order(curve):
    assert curve.is_on_curve(curve.G)
    assert (curve.n * curve.G).is_infinity           # n*G = O
    assert not (curve.n - 1) * curve.G == curve.infinity
    assert (curve.n + 1) * curve.G == curve.G


def test_known_multiples():
    assert (G + G) == Point(*G2, C)
    assert G.curve.double(G) == Point(*G2, C)
    assert (3 * G).x == G3_X
    assert (2 * G).x == G2[0] and (2 * G).y == G2[1]


def test_group_axioms():
    rng = random.Random(3)
    P, Q, R = [rng.randrange(1, C.n) * G for _ in range(3)]
    assert P + Q == Q + P                              # commutativité
    assert (P + Q) + R == P + (Q + R)                  # associativité
    assert P + C.infinity == P                         # neutre
    assert (P + (-P)).is_infinity                      # inverse
    assert C.is_on_curve(P + Q)                        # fermeture


def test_methods_agree():
    rng = random.Random(4)
    for _ in range(6):
        k = rng.randrange(1, C.n)
        a = C.scalar_mult(k, G, "affine")
        assert a == C.scalar_mult(k, G, "jacobian") == C.scalar_mult(k, G, "ladder")


def test_scalar_mult_properties():
    rng = random.Random(5)
    a, b = rng.randrange(1, C.n), rng.randrange(1, C.n)
    assert (a * G) + (b * G) == ((a + b) % C.n) * G    # distributivité
    assert a * (b * G) == (a * b % C.n) * G
    assert (-3) * G == -(3 * G)
    assert 0 * G == C.infinity
    assert C.double_scalar_mult(a, G, b, 5 * G) == ((a + 5 * b) % C.n) * G


def test_special_cases():
    assert (G + (-G)).is_infinity
    assert G + G == C.double(G)
    assert C.infinity + C.infinity == C.infinity
    # point d'ordre 2 : y = 0 (exemple sur une petite courbe y^2 = x^3 - x sur F_p)
    from crypto.weierstrass import WeierstrassCurve
    small = WeierstrassCurve("tiny", 23, -1, 0, 0, 0, 4)
    T = Point(0, 0, small)
    assert small.is_on_curve(T) and small.double(T).is_infinity


def test_encoding_roundtrip():
    rng = random.Random(6)
    for _ in range(10):
        P = rng.randrange(1, C.n) * G
        enc = C.encode_point(P)
        assert len(enc) == 33 and enc[0] in (2, 3)
        assert C.decode_point(enc) == P
    uncompressed = b"\x04" + G.x.to_bytes(32, "big") + G.y.to_bytes(32, "big")
    assert C.decode_point(uncompressed) == G


def test_decode_rejects_bad_points():
    with pytest.raises(ValueError):
        C.decode_point(b"\x04" + (1).to_bytes(32, "big") + (1).to_bytes(32, "big"))  # hors courbe
    with pytest.raises(ValueError):
        C.decode_point(b"\x05" + bytes(32))
