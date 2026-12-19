"""
blockchain.py - Chaîne et validation complète (MEMBRE 4)  -- à compléter.

validate_chain doit vérifier : liens de hachage, racine de Merkle, preuve de travail,
signatures (selon le champ scheme), nonce de compte (anti-rejeu), solde suffisant.
"""


class Blockchain:
    def __init__(self, difficulty: int = 3):
        self.difficulty = difficulty
        self.chain = []

    def add_transaction(self, tx):
        raise NotImplementedError("membre 4")

    def mine_block(self):
        raise NotImplementedError("membre 4")

    def validate_chain(self) -> bool:
        raise NotImplementedError("membre 4")
