"""block.py - Bloc (MEMBRE 4)  -- à compléter : en-tête (prev_hash, merkle_root, timestamp, nonce, difficulté), hash()."""
from dataclasses import dataclass, field


@dataclass
class Block:
    index: int
    prev_hash: bytes
    transactions: list = field(default_factory=list)
    timestamp: int = 0
    nonce: int = 0

    def merkle_root(self) -> bytes:
        raise NotImplementedError("membre 4")

    def hash(self) -> bytes:
        raise NotImplementedError("membre 4")
