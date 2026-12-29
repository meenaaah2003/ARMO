import random
import pytest
from crypto.modarith import (egcd, inv_mod, legendre, sqrt_mod, is_probable_prime,
                             next_prime, factorize_small, int_to_bytes_be, int_from_bytes_be,
                             int_to_bytes_le, int_from_bytes_le)

P_SECP = 2**256 - 2**32 - 977          # p = 3 mod 4
P_ED = 2**255 - 19                     # p = 5 mod 8
P_1MOD8 = 17                           # p = 1 mod 8 -> Tonelli-Shanks
P_BIG_1MOD8 = 2**31 * 3 + 1 if is_probable_prime(2**31 * 3 + 1) else 998244353  # 998244353 = 1 mod 8


def test_egcd_bezout():
    for a, b in [(240, 46), (17, 5), (1, 1), (123456789, 987654321)]:
        g, x, y = egcd(a, b)
        assert a * x + b * y == g
    assert egcd(240, 46)[0] == 2


@pytest.mark.parametrize("a,b", [(-12, 18), (12, -18), (-12, -18)])
def test_egcd_returns_nonnegative_gcd_for_signed_inputs(a, b):
    g, x, y = egcd(a, b)
    assert g == 6
    assert a * x + b * y == g


@pytest.mark.parametrize("p", [P_SECP, P_ED, 97, 17])
def test_inv_mod_matches_builtin(p):
    rng = random.Random(1)
    for _ in range(50):
        a = rng.randrange(1, p)
        assert inv_mod(a, p) == pow(a, -1, p)
        assert (a * inv_mod(a, p)) % p == 1


def test_inv_mod_not_invertible():
    with pytest.raises(ValueError):
        inv_mod(6, 9)
    with pytest.raises(ValueError):
        inv_mod(0, 97)


@pytest.mark.parametrize("modulus", [0, 1, -7, True])
def test_inv_mod_rejects_invalid_modulus(modulus):
    with pytest.raises(ValueError, match="entier supérieur à 1"):
        inv_mod(3, modulus)


@pytest.mark.parametrize("p", [P_SECP, P_ED, 17, 41, 998244353, 7, 13])
def test_sqrt_mod_all_cases(p):
    rng = random.Random(2)
    for _ in range(40):
        x = rng.randrange(1, p)
        a = (x * x) % p
        r = sqrt_mod(a, p)
        assert (r * r) % p == a


def test_sqrt_mod_non_residue():
    # 3 est un non-résidu modulo 7
    with pytest.raises(ValueError):
        sqrt_mod(3, 7)
    assert legendre(3, 7) == -1 and legendre(2, 7) == 1 and legendre(0, 7) == 0


@pytest.mark.parametrize("p", [0, 1, 2, 4, -7, True])
def test_legendre_and_sqrt_reject_invalid_modulus(p):
    with pytest.raises(ValueError, match="entier impair"):
        legendre(1, p)
    with pytest.raises(ValueError, match="entier impair"):
        sqrt_mod(1, p)


def test_sqrt_minus_one_ed25519():
    # -1 est un carré modulo 2^255-19 (p = 1 mod 4) : condition d'exhaustivité des formules d'Edwards
    r = sqrt_mod(P_ED - 1, P_ED)
    assert (r * r) % P_ED == P_ED - 1


def test_primality():
    assert is_probable_prime(P_SECP) and is_probable_prime(P_ED)
    assert not is_probable_prime(P_ED - 2 * 3) and not is_probable_prime(561)  # 561 = Carmichael
    assert next_prime(90) == 97
    assert factorize_small(360) == {2: 3, 3: 2, 5: 1}


@pytest.mark.parametrize("value", [0, -1, -12, True])
def test_factorize_small_rejects_nonpositive_or_boolean_input(value):
    with pytest.raises(ValueError, match="entier positif"):
        factorize_small(value)


def test_bytes_conversions():
    x = 0x0102030405
    assert int_from_bytes_be(int_to_bytes_be(x, 8)) == x
    assert int_from_bytes_le(int_to_bytes_le(x, 8)) == x
    assert int_to_bytes_be(1, 4) == b"\x00\x00\x00\x01"
    assert int_to_bytes_le(1, 4) == b"\x01\x00\x00\x00"
