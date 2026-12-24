"""Blockchain minimale : signatures, soldes, nonce de compte, Merkle et PoW."""
from copy import deepcopy
import time

from .block import Block
from .pow import mine, check


class Blockchain:
    def __init__(self, difficulty: int = 3, initial_balances=None):
        if not isinstance(difficulty, int) or difficulty < 0:
            raise ValueError("difficulty doit etre un entier positif ou nul")
        self.difficulty = difficulty
        self.initial_balances = dict(initial_balances or {})
        self.balances = dict(self.initial_balances)
        self.account_nonces = {}
        self.pending_transactions = []
        genesis = Block(index=0, prev_hash=b"\x00" * 32, timestamp=int(time.time()))
        mine(genesis, self.difficulty)
        self.chain = [genesis]

    def _pending_state(self):
        balances = dict(self.balances)
        nonces = dict(self.account_nonces)
        for tx in self.pending_transactions:
            balances[tx.sender] = balances.get(tx.sender, 0) - tx.amount
            balances[tx.recipient] = balances.get(tx.recipient, 0) + tx.amount
            nonces[tx.sender] = nonces.get(tx.sender, 0) + 1
        return balances, nonces

    def add_transaction(self, tx):
        """Ajoute seulement une transaction signee, au bon nonce et solvable."""
        if not tx.verify():
            raise ValueError("Signature de transaction invalide")
        balances, nonces = self._pending_state()
        expected_nonce = nonces.get(tx.sender, 0)
        if tx.account_nonce != expected_nonce:
            raise ValueError(f"Nonce incorrect : attendu {expected_nonce}")
        if balances.get(tx.sender, 0) < tx.amount:
            raise ValueError("Solde insuffisant")
        self.pending_transactions.append(tx)
        return True

    def mine_block(self):
        """Mine les transactions en attente et met a jour les soldes."""
        if not self.pending_transactions:
            return None
        previous = self.chain[-1]
        block = Block(
            index=len(self.chain),
            prev_hash=previous.hash(),
            transactions=list(self.pending_transactions),
            timestamp=int(time.time()),
        )
        mine(block, self.difficulty)
        for tx in block.transactions:
            self.balances[tx.sender] = self.balances.get(tx.sender, 0) - tx.amount
            self.balances[tx.recipient] = self.balances.get(tx.recipient, 0) + tx.amount
            self.account_nonces[tx.sender] = self.account_nonces.get(tx.sender, 0) + 1
        self.chain.append(block)
        self.pending_transactions.clear()
        return block

    def validate_chain(self) -> bool:
        """Rejoue toute la chaine et controle hash, Merkle, PoW, signatures et soldes."""
        if not self.chain:
            return False
        balances = dict(self.initial_balances)
        nonces = {}
        for index, block in enumerate(self.chain):
            if block.index != index:
                return False
            if index == 0:
                if block.prev_hash != b"\x00" * 32 or block.transactions:
                    return False
                if not check(block, self.difficulty):
                    return False
            else:
                previous = self.chain[index - 1]
                if block.prev_hash != previous.hash():
                    return False
                if not check(block, self.difficulty):
                    return False
                for tx in block.transactions:
                    if not tx.verify():
                        return False
                    expected_nonce = nonces.get(tx.sender, 0)
                    if tx.account_nonce != expected_nonce:
                        return False
                    if balances.get(tx.sender, 0) < tx.amount:
                        return False
                    balances[tx.sender] = balances.get(tx.sender, 0) - tx.amount
                    balances[tx.recipient] = balances.get(tx.recipient, 0) + tx.amount
                    nonces[tx.sender] = expected_nonce + 1
                # Le hash du bloc depend de sa racine Merkle : on la recalcule.
                if block.merkle_root() != __import__("chain.merkle", fromlist=["merkle_root"]).merkle_root(
                    [tx.tx_hash() for tx in block.transactions]
                ):
                    return False
        return True
