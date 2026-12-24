"""Bloc de la blockchain ARMO."""
from dataclasses import dataclass, field
import hashlib
import json

from .merkle import merkle_root as calculate_merkle_root


@dataclass
class Block:
    index: int
    prev_hash: bytes
    transactions: list = field(default_factory=list)
    timestamp: int = 0
    nonce: int = 0

    def merkle_root(self) -> bytes:
        return calculate_merkle_root([tx.tx_hash() for tx in self.transactions])

    def hash(self) -> bytes:
        """Hash canonique de l'en-tete du bloc (SHA-256)."""
        header = {
            "index": self.index,
            "prev_hash": self.prev_hash.hex(),
            "merkle_root": self.merkle_root().hex(),
            "timestamp": self.timestamp,
            "nonce": self.nonce,
        }
        encoded = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).digest()
