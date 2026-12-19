"""
transaction.py - Transaction signée (MEMBRE 4)  -- SQUELETTE À COMPLÉTER

Champs : sender (clé publique), recipient, amount, account_nonce, timestamp, scheme ("ecdsa"/"eddsa"), signature.
Points d'attention :
  * sérialisation CANONIQUE (mêmes octets signés et vérifiés partout) ;
  * le champ `scheme` choisit le vérificateur via crypto.get_scheme(scheme).
"""
from dataclasses import dataclass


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
        raise NotImplementedError("membre 4")

    def sign(self, private_key: bytes) -> None:
        raise NotImplementedError("membre 4")

    def verify(self) -> bool:
        raise NotImplementedError("membre 4")
