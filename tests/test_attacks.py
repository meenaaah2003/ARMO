import pytest

from attacks.lll import lll_reduce
from attacks.malleability import flip_s, is_high_s
from attacks.nonce_bias import collect_biased_signatures, recover_private_key as recover_bias
from attacks.nonce_reuse import recover_private_key as recover_reuse
from attacks.replay import attempt_replay
from chain.blockchain import Blockchain
from chain.transaction import Transaction
from crypto import get_scheme
from crypto.ecdsa import hash_message, keygen, sign, verify
from crypto.secp256k1 import G, n, scalar_mult


def test_lll_reduces_a_small_lattice():
    reduced = lll_reduce([[201, 37], [1648, 297]])
    norms = [sum(x * x for x in row) for row in reduced]
    assert min(norms) == 1 + 32 * 32
    assert reduced == [[1, 32], [40, 1]]


def test_reused_nonce_recovers_key_from_raw_signatures():
    d, Q = keygen()
    k = 123456789
    messages = [b"paiement 1", b"paiement 2"]
    sigs = [sign(d, msg, k=k, low_s=False) for msg in messages]
    zs = [hash_message(msg) for msg in messages]
    assert sigs[0][0] == sigs[1][0]
    recovered = recover_reuse(
        sigs[0][0], sigs[0][1], zs[0], sigs[1][1], zs[1], n,
        public_key=Q,
    )
    assert recovered == d


def test_reused_nonce_recovers_key_from_default_low_s_signatures():
    d, Q = keygen()
    k = 987654321
    messages = [b"low-s un", b"low-s deux", b"low-s trois"]
    sigs = [sign(d, msg, k=k) for msg in messages]
    zs = [hash_message(msg) for msg in messages]
    recovered = recover_reuse(
        sigs[0][0], sigs[0][1], zs[0], sigs[1][1], zs[1], n,
        public_key=Q,
    )
    assert recovered == d
    assert all(verify(Q, msg, sig) for msg, sig in zip(messages, sigs))


def test_reused_nonce_returns_none_for_unrelated_signatures():
    d, Q = keygen()
    r1, s1 = sign(d, b"un", k=111)
    r2, s2 = sign(d, b"deux", k=222)
    z1, z2 = hash_message(b"un"), hash_message(b"deux")
    assert recover_reuse(r1, s1, z1, s2, z2, n, public_key=Q) is None


def test_biased_nonce_hnp_recovers_key():
    d = 0x123456789ABCDEF123456789ABCDEF
    Q = scalar_mult(d, G)
    signatures = collect_biased_signatures(
        d, count=12, known_zero_bits=32, seed=5,
    )
    recovered = recover_bias(
        signatures, n=n, known_zero_bits=32, public_key=Q,
    )
    assert recovered == d


def test_malleability_and_low_s_countermeasure():
    d, Q = keygen()
    r, s = sign(d, b"transaction")
    twin = flip_s(r, s, n)
    assert twin == (r, n - s)
    assert is_high_s(twin[1], n)
    assert verify(Q, b"transaction", twin, low_s=False)
    assert not verify(Q, b"transaction", twin, low_s=True)


def test_replay_is_rejected_and_balances_are_unchanged():
    scheme = get_scheme("ecdsa")
    private_key, public_key = scheme.keygen(b"replay-seed")
    tx = Transaction(
        sender=public_key,
        recipient=b"bob",
        amount=25,
        account_nonce=0,
        timestamp=1,
        scheme="ecdsa",
    )
    tx.sign(private_key)
    chain = Blockchain(difficulty=0, initial_balances={public_key: 100})
    chain.add_transaction(tx)
    chain.mine_block()
    result = attempt_replay(chain, tx)
    assert result["accepted"] is False
    assert "Nonce incorrect" in result["error"]
    assert result["balance_before"] == result["balance_after"] == 75
    assert result["nonce_before"] == result["nonce_after"] == 1
