"""Rejeu de transaction et protection par nonce de compte (Membre 5)."""
from __future__ import annotations


def attempt_replay(chain, tx):
    """Tente de soumettre une transaction déjà incluse.

    Retourne un dictionnaire lisible par les tests et la démonstration :
    ``accepted``, ``error`` et l'état du compte avant/après.
    """
    sender = tx.sender
    before_balance = chain.balances.get(sender, 0)
    before_nonce = chain.account_nonces.get(sender, 0)
    try:
        chain.add_transaction(tx)
        accepted, error = True, None
    except ValueError as exc:
        accepted, error = False, str(exc)
    return {
        "accepted": accepted,
        "error": error,
        "balance_before": before_balance,
        "balance_after": chain.balances.get(sender, 0),
        "nonce_before": before_nonce,
        "nonce_after": chain.account_nonces.get(sender, 0),
    }
