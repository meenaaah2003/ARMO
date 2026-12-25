"""Démonstration des attaques et contre-mesures du Membre 5."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attacks.malleability import flip_s
from attacks.nonce_bias import collect_biased_signatures, recover_private_key as recover_bias
from attacks.nonce_reuse import recover_private_key as recover_reuse
from attacks.replay import attempt_replay
from chain.blockchain import Blockchain
from chain.transaction import Transaction
from crypto import get_scheme
from crypto.ecdsa import hash_message, keygen, sign, verify
from crypto.secp256k1 import G, n, scalar_mult


def main():
    print("=== 1. Réutilisation de nonce (signatures low-s par défaut) ===")
    d, Q = keygen()
    k = 123456789
    messages = [b"Alice paie Bob 10", b"Alice paie Bob 20"]
    sigs = [sign(d, msg, k=k) for msg in messages]
    zs = [hash_message(msg) for msg in messages]
    found = recover_reuse(
        sigs[0][0], sigs[0][1], zs[0], sigs[1][1], zs[1], n,
        public_key=Q,
    )
    print("même r :", sigs[0][0] == sigs[1][0])
    print("clé retrouvée :", found == d)

    print("\n=== 2. Biais de nonce (HNP + LLL) ===")
    d2 = 0x123456789ABCDEF123456789ABCDEF
    Q2 = scalar_mult(d2, G)
    signatures = collect_biased_signatures(
        d2, count=12, known_zero_bits=32, seed=5,
    )
    found2 = recover_bias(signatures, n=n, known_zero_bits=32, public_key=Q2)
    print("12 signatures, 32 bits de poids fort nuls")
    print("clé retrouvée :", found2 == d2)

    print("\n=== 3. Malléabilité et low-s ===")
    d3, Q3 = keygen()
    r, s = sign(d3, b"message")
    twin = flip_s(r, s, n)
    print("jumelle acceptée sans low-s :", verify(Q3, b"message", twin, low_s=False))
    print("jumelle rejetée avec low-s :", not verify(Q3, b"message", twin, low_s=True))

    print("\n=== 4. Rejeu de transaction ===")
    scheme = get_scheme("ecdsa")
    sk, pk = scheme.keygen(b"demo-replay".ljust(32, b"\x00"))
    tx = Transaction(pk, b"bob", 25, 0, 1, "ecdsa")
    tx.sign(sk)
    chain = Blockchain(difficulty=0, initial_balances={pk: 100})
    chain.add_transaction(tx)
    chain.mine_block()
    result = attempt_replay(chain, tx)
    print("rejeu accepté :", result["accepted"])
    print("erreur :", result["error"])
    print("solde inchangé :", result["balance_before"] == result["balance_after"] == 75)


if __name__ == "__main__":
    main()
