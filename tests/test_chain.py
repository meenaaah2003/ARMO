import pytest

from crypto import get_scheme
from chain.transaction import Transaction
from chain.merkle import merkle_root
from chain.block import Block
from chain.pow import mine, check
from chain.blockchain import Blockchain


def make_transaction(scheme_name="ecdsa", nonce=0, amount=10, seed=b"a" * 32):
    scheme = get_scheme(scheme_name)
    private_key, public_key = scheme.keygen(seed)
    tx = Transaction(public_key, b"bob-public-address", amount, nonce, 1700000000 + nonce, scheme_name)
    tx.sign(private_key)
    return tx, public_key


def test_transaction_signatures_for_both_real_schemes():
    for name in ("ecdsa", "eddsa"):
        tx, _ = make_transaction(name)
        assert tx.verify()
        tx.amount += 1
        assert not tx.verify()


def test_fake_scheme_is_rejected_by_production_transactions():
    scheme = get_scheme("fake")
    private_key, public_key = scheme.keygen(b"a" * 32)
    tx = Transaction(public_key, b"bob", 10, 0, 1, "fake")
    with pytest.raises(ValueError):
        tx.sign(private_key)
    tx.signature = b"\x00" * 64
    assert not tx.verify()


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


def test_mixed_real_scheme_chain_is_valid():
    ecdsa_tx, ecdsa_pk = make_transaction("ecdsa", amount=10, seed=b"\x01" * 32)
    eddsa_tx, eddsa_pk = make_transaction("eddsa", amount=20, seed=b"\x02" * 32)
    chain = Blockchain(
        difficulty=1,
        initial_balances={ecdsa_pk: 100, eddsa_pk: 100},
    )
    assert chain.add_transaction(ecdsa_tx)
    assert chain.add_transaction(eddsa_tx)
    assert chain.mine_block() is not None
    assert chain.validate_chain()
    assert chain.balances[ecdsa_pk] == 90
    assert chain.balances[eddsa_pk] == 80


def test_tampering_with_stored_transaction_invalidates_chain():
    tx, alice = make_transaction(amount=10)
    chain = Blockchain(difficulty=1, initial_balances={alice: 100})
    chain.add_transaction(tx)
    chain.mine_block()
    assert chain.validate_chain()
    chain.chain[1].transactions[0].amount = 20
    assert not chain.validate_chain()


def test_malformed_chain_returns_false():
    tx, alice = make_transaction()
    chain = Blockchain(difficulty=1, initial_balances={alice: 100})
    chain.add_transaction(tx)
    chain.mine_block()
    chain.chain[1].transactions = None
    assert not chain.validate_chain()


def test_scheme_mismatch_invalidates_transaction():
    tx, _ = make_transaction("ecdsa")
    tx.scheme = "eddsa"
    assert not tx.verify()


def test_pending_transaction_mutated_after_add_is_not_mined():
    tx, alice = make_transaction(amount=10)
    chain = Blockchain(difficulty=1, initial_balances={alice: 100})
    chain.add_transaction(tx)
    tx.amount = 200
    with pytest.raises(ValueError, match="Signature de transaction invalide"):
        chain.mine_block()
    assert len(chain.chain) == 1
    assert chain.balances[alice] == 100
