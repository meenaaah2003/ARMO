import pytest

from crypto import get_scheme
from chain.transaction import Transaction
from chain.merkle import merkle_root
from chain.block import Block
from chain.pow import mine, check
from chain.blockchain import Blockchain


def make_transaction(scheme_name="fake", nonce=0, amount=10):
    scheme = get_scheme(scheme_name)
    seed = b"a" * 32
    private_key, public_key = scheme.keygen(seed)
    tx = Transaction(public_key, b"bob-public-address", amount, nonce, 1700000000, scheme_name)
    tx.sign(private_key)
    return tx, public_key


def test_transaction_signatures_for_both_real_schemes():
    for name in ("ecdsa", "eddsa"):
        tx, _ = make_transaction(name)
        assert tx.verify()
        tx.amount += 1
        assert not tx.verify()


def test_fake_scheme_is_available_for_blockchain_development():
    tx, _ = make_transaction()
    assert tx.verify()


def test_merkle_root_is_deterministic():
    a, b = b"a" * 32, b"b" * 32
    assert merkle_root([a, b]) == merkle_root([a, b])
    assert merkle_root([]) != merkle_root([a])


def test_proof_of_work():
    block = Block(1, b"0" * 32, [], timestamp=123)
    mine(block, 1)
    assert check(block, 1)
    block.nonce += 1
    assert not check(block, 1)


def test_blockchain_accepts_valid_transaction_and_mines():
    tx, alice = make_transaction()
    chain = Blockchain(difficulty=1, initial_balances={alice: 100})
    assert chain.add_transaction(tx)
    block = chain.mine_block()
    assert block is not None
    assert chain.balances[alice] == 90
    assert chain.validate_chain()


def test_blockchain_rejects_replay_nonce():
    tx, alice = make_transaction(nonce=0)
    chain = Blockchain(difficulty=1, initial_balances={alice: 100})
    chain.add_transaction(tx)
    chain.mine_block()
    replay, _ = make_transaction(nonce=0)
    with pytest.raises(ValueError, match="Nonce incorrect"):
        chain.add_transaction(replay)


def test_blockchain_rejects_insufficient_balance():
    tx, alice = make_transaction(amount=101)
    chain = Blockchain(difficulty=1, initial_balances={alice: 100})
    with pytest.raises(ValueError, match="Solde insuffisant"):
        chain.add_transaction(tx)
