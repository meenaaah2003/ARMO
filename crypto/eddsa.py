"""
eddsa.py - EdDSA / Ed25519 (MEMBRE 3)

Implementation selon RFC 8032.
"""

import hashlib
import secrets

from .interface import SignatureScheme
from .edwards import ED25519
from .modarith import int_to_bytes_le, int_from_bytes_le


def _clamp_scalar(digest):
    """Applique le clamping RFC 8032 au premier bloc de SHA-512."""
    h = bytearray(digest[:32])

    h[0] &= 248
    h[31] &= 63
    h[31] |= 64

    return int_from_bytes_le(bytes(h))


def _hash_to_scalar(data, order):
    """SHA-512(data), converti en little-endian modulo l."""
    digest = hashlib.sha512(data).digest()
    return int_from_bytes_le(digest) % order


class EdDSAScheme(SignatureScheme):

    name = "eddsa"
    public_key_size = 32
    signature_size = 64

    def __init__(self):
        self.curve = ED25519
        self.l = ED25519.l
        self.B = ED25519.B

    def _check_private_key(self, private_key):
        if not isinstance(private_key, bytes) or len(private_key) != 32:
            raise ValueError("La cle privee Ed25519 doit contenir 32 octets.")

    def _decode_point(self, encoded):
        """Decode un point et verifie que son encodage est canonique."""
        if not isinstance(encoded, bytes) or len(encoded) != 32:
            raise ValueError("Encodage de point invalide.")

        point = self.curve.decode_point(encoded)

        if self.curve.encode_point(point) != encoded:
            raise ValueError("Encodage non canonique.")

        return point

    def keygen(self, seed=None):
        """
        Genere une paire de cles.
        Retourne (private_key, public_key).
        """
        if seed is None:
            seed = secrets.token_bytes(32)

        self._check_private_key(seed)

        return seed, self.public_key(seed)

    def public_key(self, private_key):
        """Calcule A = a * B."""
        self._check_private_key(private_key)

        h = hashlib.sha512(private_key).digest()
        a = _clamp_scalar(h)

        A = self.curve.mul_base(a)

        return self.curve.encode_point(A)

    def sign(self, private_key, message):
        """Signe un message selon RFC 8032."""

        self._check_private_key(private_key)

        if not isinstance(message, bytes):
            raise ValueError("Le message doit etre de type bytes.")

        # Etape 1 : hash de la seed
        h = hashlib.sha512(private_key).digest()

        # Etape 2 : separation du scalaire secret et du prefixe
        a = _clamp_scalar(h)
        prefix = h[32:]

        # Etape 3 : calcul de la cle publique
        A = self.curve.encode_point(self.curve.mul_base(a))

        # Etape 4 : calcul du nonce deterministe
        r = _hash_to_scalar(prefix + message, self.l)

        # Etape 5 : calcul de R = r * B
        R_point = self.curve.mul_base(r)
        R = self.curve.encode_point(R_point)

        # Etape 6 : calcul du challenge
        k = _hash_to_scalar(R + A + message, self.l)

        # Etape 7 : calcul de S
        S = (r + k * a) % self.l

        # Signature finale : R || S
        return R + int_to_bytes_le(S, 32)

    def verify(self, public_key, message, signature):
        """
        Verifie une signature Ed25519.
        Retourne False en cas de signature mal formee.
        """

        if not isinstance(public_key, bytes):
            return False

        if not isinstance(message, bytes):
            return False

        if not isinstance(signature, bytes):
            return False

        if len(public_key) != 32 or len(signature) != 64:
            return False

        try:
            # Separation de la signature
            R_bytes = signature[:32]
            S_bytes = signature[32:]

            # Conversion de S
            S = int_from_bytes_le(S_bytes)

            if S >= self.l:
                return False

            # Decodage des points
            R = self._decode_point(R_bytes)
            A = self._decode_point(public_key)

            # Verification de l'appartenance au sous-groupe principal
            if not self.curve.is_in_prime_subgroup(R):
                return False

            if not self.curve.is_in_prime_subgroup(A):
                return False

            # Rejet des cles publiques de petit ordre
            if self.curve.is_small_order(A):
                return False

            # Calcul du challenge
            k = _hash_to_scalar(R_bytes + public_key + message, self.l)

            # Verification : S*B == R + k*A
            left = self.curve.mul_base(S)
            right = R + self.curve.scalar_mult(k, A)

            return left == right

        except Exception:
            return False