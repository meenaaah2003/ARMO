"""
interface.py - Contrat commun à tous les schémas de signature (FIGÉ AU JOUR 1)

ECDSA (membre 2), EdDSA (membre 3) et le faux schéma de test (membre 4) respectent
EXACTEMENT cette interface, ce qui permet à la blockchain de les utiliser sans changer de code.

Formats :
  * clé privée  : 32 octets
  * clé publique: ECDSA/secp256k1 = 33 octets (compressée) ; EdDSA/Ed25519 = 32 octets
  * signature   : 64 octets  (ECDSA : r||s big-endian ; EdDSA : R||S selon RFC 8032)
"""
from __future__ import annotations
from abc import ABC, abstractmethod


class SignatureScheme(ABC):
    name: str = "abstract"          # valeur du champ "type de schéma" dans une transaction
    public_key_size: int = 0
    signature_size: int = 64

    @abstractmethod
    def keygen(self, seed: bytes | None = None) -> tuple[bytes, bytes]:
        """Retourne (clé_privée, clé_publique). `seed` permet des tests reproductibles."""

    @abstractmethod
    def public_key(self, private_key: bytes) -> bytes:
        """Clé publique correspondant à la clé privée."""

    @abstractmethod
    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """Signature (64 octets) de `message`."""

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """True si la signature est valide, False sinon (ne lève jamais pour une signature mal formée)."""
