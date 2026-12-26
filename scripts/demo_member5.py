"""Démonstration Membre 5 : attaques -> contre-mesures -> chiffres.
Lancer : python scripts/demo_member5.py [--auto] [--full] [--bench]
"""
from __future__ import annotations
import argparse, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attacks.malleability import flip_s, is_high_s
from attacks.nonce_bias import collect_biased_signatures, recover_private_key as recover_bias
from attacks.nonce_reuse import recover_private_key as recover_reuse
from attacks.replay import attempt_replay
from chain.blockchain import Blockchain
from chain.transaction import Transaction
from crypto import get_scheme
from crypto.ecdsa import (hash_message, sign, verify, sig_to_bytes,
                          sig_from_bytes, pubkey_from_bytes)
from crypto.secp256k1 import n

# ---------- habillage terminal (sans dépendance) ----------
_TTY = sys.stdout.isatty()
def _c(code, s): return f"\033[{code}m{s}\033[0m" if _TTY else s
def bold(s): return _c("1", s)
def ok(s):   return _c("32", "✓ " + s)
def bad(s):  return _c("31", "✗ " + s)
def warn(s): return _c("33", "! " + s)
def banner(t): print("\n" + bold("═" * 64) + "\n" + bold(t) + "\n" + bold("═" * 64))
def pause(auto):
    if not auto:
        input(_c("90", "  [Entrée pour continuer…]"))

RESULTS = []
def record(name, passed): RESULTS.append((name, passed))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--auto", action="store_true", help="pas de pause (CI/vidéo)")
    ap.add_argument("--full", action="store_true", help="balayage HNP étendu")
    ap.add_argument("--bench", action="store_true", help="mini-bench + graphiques à la fin")
    args = ap.parse_args()

    ecdsa = get_scheme("ecdsa")
    eddsa = get_scheme("eddsa")
    alice_sk, alice_pk = ecdsa.keygen(b"alice".ljust(32, b"\x00"))
    eve_sk,   eve_pk   = ecdsa.keygen(b"eve".ljust(32, b"\x00"))
    d_alice = int.from_bytes(alice_sk, "big")
    Q_alice = pubkey_from_bytes(alice_pk)          # ce que la chaîne publie

    # ── Acte 1 : la chaîne honnête ──────────────────────────────────────────
    banner("ACTE 1 — Alice paie sur la chaîne (difficulty=0 pour la démo)")
    chain = Blockchain(difficulty=0, initial_balances={alice_pk: 100, eve_pk: 0})
    k_buggy = 123456789                            # RNG cassé : nonce réutilisé
    txs = []
    for nonce, amount in ((0, 10), (1, 20)):
        tx = Transaction(alice_pk, b"bob", amount, nonce, 1700000000 + nonce, "ecdsa")
        # signature volontairement vulnérable (k imposé) sur les octets réels de la tx
        tx.signature = sig_to_bytes(sign(d_alice, tx.signing_bytes(), k=k_buggy))
        assert chain.add_transaction(tx)
        txs.append(tx)
    chain.mine_block()
    print(f"  solde Alice={chain.balances[alice_pk]}  Eve={chain.balances[eve_pk]}")
    print(ok("chaîne valide : " + str(chain.validate_chain())))
    pause(args.auto)

    # ── Acte 2 : ce que voit l'attaquante (données publiques seulement) ─────
    banner("ACTE 2 — Eve ne lit QUE le registre : r, s, z, clé publique")
    seen = []
    for tx in chain.chain[1].transactions:
        r, s = sig_from_bytes(tx.signature)
        z = hash_message(tx.signing_bytes())
        seen.append((r, s, z))
        print(f"  tx#{tx.account_nonce}  r={r:064x}")
    same_r = seen[0][0] == seen[1][0]
    print(bad("r IDENTIQUE sur deux transactions → nonce réutilisé") if same_r
          else ok("r différents"))
    record("réutilisation détectée (r égal)", same_r)
    pause(args.auto)

    # ── Acte 3a : réutilisation → clé privée → VOL ──────────────────────────
    banner("ACTE 3a — Réutilisation de nonce : récupération de clé puis vidage du compte")
    t0 = time.perf_counter()
    d_rec = recover_reuse(seen[0][0], seen[0][1], seen[0][2],
                          seen[1][1], seen[1][2], n, public_key=Q_alice)
    dt = time.perf_counter() - t0
    print(f"  clé réelle   : {d_alice:064x}")
    print(f"  clé retrouvée: {d_rec:064x}" if d_rec else "  échec")
    print(ok(f"clé 256 bits retrouvée en {dt*1000:.1f} ms"))
    record("clé privée retrouvée (réutilisation)", d_rec == d_alice)

    if d_rec == d_alice:
        stolen = Transaction(alice_pk, eve_pk, chain.balances[alice_pk],
                             2, 1700000099, "ecdsa")
        stolen.sign(d_rec.to_bytes(32, "big"))     # Eve signe avec la clé volée
        chain.add_transaction(stolen)
        chain.mine_block()
        print(bad(f"TRANSACTION FORGÉE ACCEPTÉE — Alice={chain.balances[alice_pk]} "
                  f"Eve={chain.balances[eve_pk]}"))
        print(ok("validate_chain() = " + str(chain.validate_chain())))
        record("vol forgé validé par la chaîne", chain.balances[alice_pk] == 0)
    pause(args.auto)

    # ── Acte 3b : biais de nonce (HNP + LLL) avec seuil ─────────────────────
    banner("ACTE 3b — Nonces biaisés (HNP/LLL) : balayage (m signatures, b bits nuls)")
    d2 = 0x123456789ABCDEF123456789ABCDEF
    Q2 = pubkey_from_bytes(ecdsa.public_key(d2.to_bytes(32, "big")))
    combos = [(12, 32), (6, 32)] + ([(20, 16), (8, 32)] if args.full else [])
    print(f"  {'m':>3} {'b':>3} {'m·b':>5} {'≥256?':>6}  {'résultat':>10}  {'temps LLL':>10}")
    for m, b in combos:
        sigs = collect_biased_signatures(d2, count=m, known_zero_bits=b, seed=5)
        t0 = time.perf_counter()
        got = recover_bias(sigs, n=n, known_zero_bits=b, public_key=Q2)
        dt = time.perf_counter() - t0
        good = got == d2
        print(f"  {m:>3} {b:>3} {m*b:>5} {'oui' if m*b>=256 else 'non':>6}  "
              f"{('CLÉ ✓' if good else 'échec ✗'):>10}  {dt:>8.2f} s")
        if (m, b) == (12, 32):
            record("HNP/LLL retrouve la clé (12 sigs, 32 bits)", good)
    print(warn("règle empirique : il faut m·b ≳ 256 bits d'information"))
    pause(args.auto)

    # ── Acte 4 : contre-mesures ─────────────────────────────────────────────
    banner("ACTE 4 — Contre-mesures : RFC 6979, low-s, nonce de compte")
    # 4.1 RFC 6979 empêche la réutilisation
    r1, _ = sign(d_alice, b"paiement 1")
    r2, _ = sign(d_alice, b"paiement 2")
    safe = recover_reuse(r1, sign(d_alice, b"paiement 1")[1], hash_message(b"paiement 1"),
                         sign(d_alice, b"paiement 2")[1], hash_message(b"paiement 2"),
                         n, public_key=Q_alice) is None
    print(ok("RFC 6979 : r différents → attaque de réutilisation échoue") if safe
          else bad("réutilisation encore possible"))
    record("RFC 6979 neutralise la réutilisation", safe and r1 != r2)

    # 4.2 low-s ne protège PAS contre la réutilisation, mais tue la malléabilité
    tx = Transaction(alice_pk, b"bob", 5, 0, 1, "ecdsa"); tx.sign(alice_sk)
    r, s = sig_from_bytes(tx.signature)
    twin = flip_s(r, s, n)
    msg = tx.signing_bytes()
    print(ok("low-s n'empêche pas la réutilisation (cf. acte 3a, signatures low-s par défaut)"))
    h1, h2 = tx.tx_hash(), Transaction(alice_pk, b"bob", 5, 0, 1, "ecdsa",
                                       sig_to_bytes(twin)).tx_hash()
    print(f"  même paiement, tx_hash différent : {h1.hex()[:16]}… ≠ {h2.hex()[:16]}…")
    m_ok = (verify(Q_alice, msg, twin, low_s=False)
            and not verify(Q_alice, msg, twin, low_s=True) and h1 != h2)
    print(ok("malléabilité (r,n-s) : valide sans low-s, REJETÉE en production") if m_ok
          else bad("malléabilité non conforme"))
    record("low-s bloque la malléabilité", m_ok)

    # 4.3 rejeu local rejeté, mais rejeu inter-chaînes possible (limite documentée)
    chainA = Blockchain(difficulty=0, initial_balances={alice_pk: 100})
    txA = Transaction(alice_pk, b"bob", 25, 0, 1, "ecdsa"); txA.sign(alice_sk)
    chainA.add_transaction(txA); chainA.mine_block()
    resA = attempt_replay(chainA, txA)
    chainB = Blockchain(difficulty=0, initial_balances={alice_pk: 100})  # même genèse
    resB = attempt_replay(chainB, txA)
    print(ok(f"rejeu sur la même chaîne rejeté : « {resA['error']} »"))
    print(warn(f"rejeu sur une AUTRE chaîne accepté={resB['accepted']} "
               f"→ un chain-id dans les octets signés est nécessaire"))
    record("nonce de compte bloque le rejeu local", not resA["accepted"])
    record("rejeu inter-chaînes démontré (limite)", resB["accepted"])

    # 4.4 EdDSA : nonce déterministe, aucun RNG à la signature
    esk, epk = eddsa.keygen(b"ed".ljust(32, b"\x00"))
    det = eddsa.sign(esk, b"msg") == eddsa.sign(esk, b"msg")
    print(ok("Ed25519 : signatures identiques (nonce dérivé clé+message, pas de RNG)") if det
          else bad("Ed25519 non déterministe"))
    record("EdDSA déterministe", det)
    pause(args.auto)

    # ── Acte 5 : chiffres ───────────────────────────────────────────────────
    if args.bench:
        banner("ACTE 5 — Mini-bench en direct + graphiques")
        from bench.benchmark import time_call, run
        msg = b"benchmark message"
        rows = []
        sk, pk = ecdsa.keygen(); sg = ecdsa.sign(sk, msg)
        rows.append(("maison ECDSA verify", time_call(lambda: ecdsa.verify(pk, msg, sg), 5, 3)))
        esk, epk = eddsa.keygen(); esg = eddsa.sign(esk, msg)
        rows.append(("maison EdDSA verify", time_call(lambda: eddsa.verify(epk, msg, esg), 5, 3)))
        try:
            from ecdsa import SigningKey, SECP256k1
            from ecdsa.util import sigencode_string, sigdecode_string
            rsk = SigningKey.generate(curve=SECP256k1); rvk = rsk.get_verifying_key()
            rsg = rsk.sign(msg, sigencode=sigencode_string)
            rows.append(("python-ecdsa verify",
                         time_call(lambda: rvk.verify(rsg, msg, sigdecode=sigdecode_string), 5, 3)))
        except ImportError: pass
        try:
            from nacl.signing import SigningKey as NSK
            nsk = NSK.generate(); nsg = nsk.sign(msg).signature
            rows.append(("PyNaCl verify",
                         time_call(lambda: nsk.verify_key.verify(msg, nsg), 5, 3)))
        except ImportError: pass
        for name, st in rows:
            print(f"  {name:<22} {st['mean_ms']:8.3f} ms")
        out = run(number=5, repeats=3)             # régénère CSV + PNG dans bench/
        print(ok(f"graphiques : {out['timings'] and 'bench/timings.png, sizes.png, throughput.png'}"))

    # ── Tableau final ───────────────────────────────────────────────────────
    banner("TABLEAU DE BORD")
    for name, passed in RESULTS:
        print("  " + (ok(name) if passed else bad(name)))
    n_ok = sum(p for _, p in RESULTS)
    print(bold(f"\n  {n_ok}/{len(RESULTS)} démonstrations réussies"))

if __name__ == "__main__":
    main()