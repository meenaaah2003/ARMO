from crypto.secp256k1 import G, n, is_on_curve, scalar_mult
from crypto.ecdsa import keygen
import pytest

def test_keygen():
    d, Q = keygen()
    assert 1 <= d < n
    assert is_on_curve(Q)
    assert Q == scalar_mult(d, G)


from crypto.ecdsa import sign

def test_sign_forme():
    d, Q = keygen()
    r, s = sign(d, b"bonjour")
    assert 1 <= r < n
    assert 1 <= s < n

def test_sign_k_fixe_donne_meme_signature():
    d, Q = keygen()
    assert sign(d, b"abc", k=12345) == sign(d, b"abc", k=12345)

from crypto.ecdsa import verify

def test_verify_ok():
    d, Q = keygen()
    sig = sign(d, b"Alice paie Bob")
    assert verify(Q, b"Alice paie Bob", sig)

def test_verify_message_modifie():
    d, Q = keygen()
    sig = sign(d, b"Alice paie Bob 10")
    assert not verify(Q, b"Alice paie Bob 99", sig)

def test_verify_mauvaise_cle():
    d, Q = keygen()
    _, Q2 = keygen()
    sig = sign(d, b"abc")
    assert not verify(Q2, b"abc", sig)

def test_sign_est_low_s():
    d, Q = keygen()
    for i in range(20):
        r, s = sign(d, b"msg %d" % i)
        assert s <= n // 2

def test_malleabilite_refusee():
    d, Q = keygen()
    r, s = sign(d, b"Alice paie Bob")
    assert verify(Q, b"Alice paie Bob", (r, s))
    assert not verify(Q, b"Alice paie Bob", (r, n - s))   # la jumelle est refusée

def test_k_invalide():
    d, Q = keygen()
    with pytest.raises(ValueError):
        sign(d, b"abc", k=0)


def test_k_trop_grand():
    d, Q = keygen()
    with pytest.raises(ValueError):
        sign(d, b"abc", k=n)

def test_k_valide_accepte():
    d, Q = keygen()
    r, s = sign(d, b"abc", k=12345)
    assert verify(Q, b"abc", (r, s))

from crypto.ecdsa import generate_k

def test_k_deterministe():
    d, Q = keygen()
    assert generate_k(d, b"abc") == generate_k(d, b"abc")

def test_k_different_selon_message():
    d, Q = keygen()
    assert generate_k(d, b"abc") != generate_k(d, b"abd")

def test_signature_deterministe():
    d, Q = keygen()
    assert sign(d, b"abc") == sign(d, b"abc")

def test_attaque_nonce_impossible_en_6979():
    d, Q = keygen()
    r1, _ = sign(d, b"message 1")
    r2, _ = sign(d, b"message 2")
    assert r1 != r2        # k différents, donc r différents