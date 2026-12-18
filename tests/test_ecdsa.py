from crypto.secp256k1 import G, n, is_on_curve, scalar_mult
from crypto.ecdsa import keygen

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