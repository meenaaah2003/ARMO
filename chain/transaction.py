"""Transactions signees ECDSA ou EdDSA pour la blockchain ARMO."""
from dataclasses import dataclass
import hashlib
import json

from crypto import get_scheme


@dataclass
class Transaction:
    sender: bytes
    recipient: bytes
    amount: int
    account_nonce: int
    timestamp: int
    scheme: str
    signature: bytes = b""

    def signing_bytes(self) -> bytes:
        """Produit une representation JSON stable, identique a chaque verification."""
        if not isinstance(self.sender, bytes) or not isinstance(self.recipient, bytes):
            raise TypeError("sender et recipient doivent etre des bytes")
        if not isinstance(self.amount, int) or isinstance(self.amount, bool) or self.amount <= 0:
            raise ValueError("amount doit etre un entier strictement positif")
        if not isinstance(self.account_nonce, int) or self.account_nonce < 0:
            raise ValueError("account_nonce doit etre un entier positif ou nul")
        if not isinstance(self.timestamp, int) or self.timestamp < 0:
            raise ValueError("timestamp doit etre un entier positif ou nul")
        if self.scheme not in ("ecdsa", "eddsa", "fake"):
            raise ValueError("scheme doit etre ecdsa, eddsa ou fake")

        data = {
            "sender": self.sender.hex(),
            "recipient": self.recipient.hex(),
            "amount": self.amount,
            "account_nonce": self.account_nonce,
            "timestamp": self.timestamp,
            "scheme": self.scheme,
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, private_key: bytes) -> None:
        """Signe les champs de la transaction avec le schema choisi."""
        self.signature = get_scheme(self.scheme).sign(private_key, self.signing_bytes())

    def verify(self) -> bool:
        """Verifie la signature sans laisser remonter les erreurs de format."""
        try:
            if not isinstance(self.signature, bytes) or not self.signature:
                return False
            return get_scheme(self.scheme).verify(self.sender, self.signing_bytes(), self.signature)
        except (ValueError, TypeError, KeyError, OverflowError):
            return False

    def tx_hash(self) -> bytes:
        """Empreinte SHA-256 de la transaction, signature comprise."""
        return hashlib.sha256(self.signing_bytes() + self.signature).digest()
