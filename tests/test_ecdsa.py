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


from ecdsa import SigningKey, SECP256k1
from ecdsa.util import sigencode_string
import hashlib

def test_comparaison_bibliotheque():
    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    msg = b"Alice paie Bob"

    sk = SigningKey.from_secret_exponent(d, curve=SECP256k1, hashfunc=hashlib.sha256)
    sig = sk.sign_deterministic(msg, sigencode=sigencode_string)
    r_lib = int.from_bytes(sig[:32], "big")
    s_lib = int.from_bytes(sig[32:], "big")

    if s_lib > n // 2:          # la bibliothèque ne fait pas low-s
        s_lib = n - s_lib

    assert sign(d, msg) == (r_lib, s_lib)

VECTEURS_SECP256K1 = [
    # (d, message, r, s), source : gist scalahub (RFC 6979, secp256k1, SHA-256)
    (1, b"Absence makes the heart grow fonder.",
     0xAFFF580595971B8C1700E77069D73602AEF4C2A760DBD697881423DFFF845DE8,
     0x579ADB6A1AC03ACDE461B5821A049EBD39A8A8EBF2506B841B15C27342D2E342),
    (2, b"Actions speak louder than words.",
     0x85F28BBC90975B1907A51CBFE7BF0DC1AC74ADE49318EE97498DBBDE3894A31C,
     0x241D24DA8D263E7AF7FF49BCA6A7A850F0E087FAF6FEF44F85851B0283C3F026),
    (3, b"All for one and one for all.",
     0x502C6AC38E1C68CE68F044F5AB680F2880A6C1CD34E70F2B4F945C6FD30ABD03,
     0x18EF5C6C3392B9D67AD5109C85476A0E159425D7F6ACE2CEBEAA65F02F210BBB),
]

@pytest.mark.parametrize("d, msg, r, s", VECTEURS_SECP256K1)
def test_vecteurs_rfc6979_secp256k1(d, msg, r, s):
    assert sign(d, msg) == (r, s)


from crypto.ecdsa import (sig_to_bytes, sig_from_bytes, pubkey_to_bytes,
                          pubkey_from_bytes, sign_bytes, verify_bytes)

def test_pubkey_aller_retour():
    d, Q = keygen()
    pk = pubkey_to_bytes(Q)
    assert len(pk) == 33
    assert pubkey_from_bytes(pk) == Q

def test_pubkey_G_compressee():
    x, y = G
    assert pubkey_to_bytes(G) == b"\x02" + x.to_bytes(32, "big")   # y de G est pair

def test_signature_aller_retour():
    d, Q = keygen()
    sig = sign(d, b"abc")
    data = sig_to_bytes(sig)
    assert len(data) == 64
    assert sig_from_bytes(data) == sig

def test_interface_octets():
    d, Q = keygen()
    pk = pubkey_to_bytes(Q)
    sig = sign_bytes(d, b"Alice paie Bob")
    assert verify_bytes(pk, b"Alice paie Bob", sig)
    assert not verify_bytes(pk, b"Alice paie Bob 99", sig)

def test_pubkey_invalide_refusee():
    assert not verify_bytes(b"\x05" + b"\x00" * 32, b"abc", b"\x00" * 64)



def test_malleabilite_sans_low_s():
    d, Q = keygen()
    r, s = sign(d, b"Alice paie Bob")
    jumelle = (r, n - s)
    assert verify(Q, b"Alice paie Bob", jumelle, low_s=False)   # acceptée sans contre-mesure
    assert not verify(Q, b"Alice paie Bob", jumelle)            # refusée avec low-s


def test_signature_brute_sans_low_s():
    d, Q = keygen()
    r_raw, s_raw = sign(d, b"mode vulnerable", k=12345, low_s=False)
    r_low, s_low = sign(d, b"mode vulnerable", k=12345, low_s=True)
    assert r_raw == r_low
    assert s_low in (s_raw, n - s_raw)
    assert verify(Q, b"mode vulnerable", (r_raw, s_raw), low_s=False)
    if s_raw > n // 2:
        assert not verify(Q, b"mode vulnerable", (r_raw, s_raw), low_s=True)


def test_rfc6979_p256_sha256_sample():
    """RFC 6979, annexe A.2.5 : P-256 + SHA-256, message 'sample'."""
    from crypto.ecdsa import P256

    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    qx = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    qy = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    k = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    r = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    s = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8

    assert generate_k(d, b"sample", curve=P256) == k
    assert sign(d, b"sample", low_s=False, curve=P256) == (r, s)
    assert verify((qx, qy), b"sample", (r, s), low_s=False, curve=P256)
    assert not verify((qx, qy), b"sample", (r, s), low_s=True, curve=P256)