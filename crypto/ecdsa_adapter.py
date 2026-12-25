import hashlib

from .interface import SignatureScheme
from .secp256k1 import G, n, scalar_mult
from . import ecdsa as ecdsa_impl


class ECDSAScheme(SignatureScheme):

    name = "ecdsa"
    public_key_size = 33
    signature_size = 64

    def __init__(self, curve=None, low_s=True):
        if curve is not None:
            raise NotImplementedError(
                "Only secp256k1 is supported"
            )
        self.low_s = low_s

    @staticmethod
    def _private_scalar(private_key):
        if not isinstance(private_key, bytes):
            raise ValueError("Private key must be bytes")

        if len(private_key) != 32:
            raise ValueError("Private key must contain 32 bytes")

        d = int.from_bytes(private_key, "big")

        if not 1 <= d < n:
            raise ValueError("Invalid private key")

        return d

    def keygen(self, seed=None):
        if seed is None:
            d, _ = ecdsa_impl.keygen()
        else:
            if not isinstance(seed, bytes):
                raise ValueError("Seed must be bytes")

            d = (
                int.from_bytes(hashlib.sha256(seed).digest(), "big")
                % (n - 1)
            ) + 1

        private_key = d.to_bytes(32, "big")
        public_key = self.public_key(private_key)

        return private_key, public_key

    def public_key(self, private_key):
        d = self._private_scalar(private_key)
        Q = scalar_mult(d, G)

        return ecdsa_impl.pubkey_to_bytes(Q)

    def sign(self, private_key, message):
        d = self._private_scalar(private_key)

        signature = ecdsa_impl.sign(d, message, low_s=self.low_s)

        return ecdsa_impl.sig_to_bytes(signature)

    def verify(self, public_key, message, signature):
        try:
            Q = ecdsa_impl.pubkey_from_bytes(public_key)
            sig = ecdsa_impl.sig_from_bytes(signature)

            return ecdsa_impl.verify(
                Q,
                message,
                sig,
                low_s=self.low_s
            )

        except (ValueError, TypeError, ZeroDivisionError,
                OverflowError, IndexError):
            return False