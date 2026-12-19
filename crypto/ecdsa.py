"""
ecdsa.py - ECDSA sur secp256k1 (MEMBRE 2)  -- SQUELETTE À COMPLÉTER

Utilise les briques du membre 1 :
    from .weierstrass import SECP256K1, P256
    from .modarith import inv_mod, int_to_bytes_be, int_from_bytes_be

À faire (dans l'ordre) :
  1. keygen / public_key (d dans [1, n-1], Q = d*G, encodage compressé 33 octets)
  2. sign(sk, msg, k=None) : k imposable (MODE VULNÉRABLE pour l'attaque du membre 5)
  3. nonce déterministe RFC 6979 (HMAC-SHA256) quand k=None
  4. verify : u1 = z/s, u2 = r/s, R = u1*G + u2*Q, accepter si x(R) = r mod n
  5. option low_s (s -> n - s si s > n/2) activable/désactivable
  6. comparaison avec une bibliothèque de référence (tests/test_ecdsa.py)
Vecteurs : RFC 6979 annexe A.2 (courbes NIST, ex. P-256 -> utiliser curve=P256).
"""
from .interface import SignatureScheme


class ECDSAScheme(SignatureScheme):
    name = "ecdsa"
    public_key_size = 33
    signature_size = 64

    def __init__(self, curve=None, low_s: bool = True):
        self.low_s = low_s

    def keygen(self, seed=None):
        raise NotImplementedError("membre 2")

    def public_key(self, private_key):
        raise NotImplementedError("membre 2")

    def sign(self, private_key, message, k=None):
        raise NotImplementedError("membre 2")

    def verify(self, public_key, message, signature):
        raise NotImplementedError("membre 2")
