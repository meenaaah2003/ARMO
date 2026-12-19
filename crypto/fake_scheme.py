"""
fake_scheme.py - FAUX schéma de signature (pour le MEMBRE 4, en attendant ECDSA/EdDSA)

!!! AUCUNE SÉCURITÉ !!! Sert uniquement à faire avancer la blockchain (transactions, blocs,
preuve de travail, validation) avant que les vrais schémas soient prêts.
À remplacer par "ecdsa" / "eddsa" dès qu'ils passent leurs vecteurs de test.
"""
import hashlib
import os

from .interface import SignatureScheme


class FakeScheme(SignatureScheme):
    name = "fake"
    public_key_size = 32
    signature_size = 64

    def keygen(self, seed=None):
        sk = hashlib.sha256(seed).digest() if seed else os.urandom(32)
        return sk, self.public_key(sk)

    def public_key(self, private_key):
        return hashlib.sha256(b"pk" + private_key).digest()

    def sign(self, private_key, message):
        pk = self.public_key(private_key)
        return hashlib.sha256(pk + message).digest() + hashlib.sha256(message + pk).digest()

    def verify(self, public_key, message, signature):
        expected = hashlib.sha256(public_key + message).digest() + hashlib.sha256(message + public_key).digest()
        return signature == expected
