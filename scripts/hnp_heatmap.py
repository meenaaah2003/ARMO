"""Heatmap de succès de l'attaque HNP/LLL -> bench/hnp_heatmap.png
Lancer : uv run python scripts/hnp_heatmap.py [--quick]
"""
from __future__ import annotations
import argparse, sys, time
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))                      # <- le bootstrap qui manquait

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from attacks.nonce_bias import collect_biased_signatures, recover_private_key
from crypto import get_scheme
from crypto.ecdsa import pubkey_from_bytes
from crypto.secp256k1 import n


# --- LLL exact de secours (Gram-Schmidt rationnel, mises à jour incrémentales) ---
def _lll_exact(basis, delta=Fraction(3, 4)):
    B = [list(map(int, r)) for r in basis]
    n = len(B)
    if n == 0:
        return []
    m = len(B[0])
    mu = [[Fraction(0)] * n for _ in range(n)]
    for i in range(n):
        mu[i][i] = Fraction(1)
    Bn = [Fraction(0)] * n

    def gso():
        Bs = []
        for i in range(n):
            v = [Fraction(x) for x in B[i]]
            for j in range(i):
                mu[i][j] = (sum(Fraction(B[i][t]) * Bs[j][t] for t in range(m)) / Bn[j]
                            if Bn[j] else Fraction(0))
                v = [v[t] - mu[i][j] * Bs[j][t] for t in range(m)]
            Bs.append(v)
            Bn[i] = sum(x * x for x in v)
            mu[i][i] = Fraction(1)

    gso()
    k, half = 1, Fraction(1, 2)
    while k < n:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > half:
                q = round(mu[k][j])
                if q:
                    B[k] = [B[k][t] - q * B[j][t] for t in range(m)]
                    for t in range(j + 1):
                        mu[k][t] -= q * mu[j][t]
        if Bn[k] >= (delta - mu[k][k - 1] ** 2) * Bn[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            m0 = mu[k][k - 1]
            Bnew = Bn[k] + m0 * m0 * Bn[k - 1]
            if Bnew == 0:
                gso()
            else:
                mu[k][k - 1] = m0 * Bn[k - 1] / Bnew
                Bn[k] = Bn[k - 1] * Bn[k] / Bnew
                Bn[k - 1] = Bnew
                for j in range(k - 1):
                    mu[k][j], mu[k - 1][j] = mu[k - 1][j], mu[k][j]
                for i in range(k + 1, n):
                    t = mu[i][k]
                    mu[i][k] = mu[i][k - 1] - m0 * t
                    mu[i][k - 1] = t + mu[k][k - 1] * mu[i][k]
            k = max(k - 1, 1)
    return B


def _robust_lll(basis, delta=Fraction(3, 4)):
    from attacks.lll import lll_reduce
    try:
        return lll_reduce(basis, delta=delta)      # SymPy, rapide
    except AssertionError:                          # sanity-check SymPy qui casse
        return _lll_exact(basis, delta)             # secours exact, ne casse pas


# auto-vérification du secours sur le vecteur de test connu
assert min(sum(x * x for x in r) for r in _lll_exact([[201, 37], [1648, 297]])) == 1 + 32 * 32

# nonce_bias a importé lll_reduce par nom : on remplace sa référence
import attacks.nonce_bias as nb
nb.lll_reduce = _robust_lll


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="grille réduite (aperçu rapide)")
    args = ap.parse_args()

    d = 0x123456789ABCDEF123456789ABCDEF
    Q = pubkey_from_bytes(get_scheme("ecdsa").public_key(d.to_bytes(32, "big")))
    ms = [4, 8, 12, 20] if args.quick else [4, 6, 8, 12, 16, 20]
    bs = [8, 16, 32] if args.quick else [8, 16, 24, 32]

    grid = []
    for m in ms:
        row = []
        for b in bs:
            t0 = time.perf_counter()
            sigs = collect_biased_signatures(d, m, b, seed=5)
            try:
                got = recover_private_key(sigs, n=n, known_zero_bits=b, public_key=Q)
                ok = int(got == d)
            except Exception:
                ok = 0                              # échec = pas de récupération
            row.append(ok)
            print(f"m={m:2d} b={b:2d} m*b={m*b:3d} -> {'CLÉ ✓' if ok else 'échec ✗'} "
                  f"({time.perf_counter()-t0:.1f}s)")
        grid.append(row)

    fig, ax = plt.subplots(figsize=(6, 5))
    ax.imshow(grid, cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(bs)), bs)
    ax.set_yticks(range(len(ms)), ms)
    ax.set_xlabel("bits de poids fort nuls (b)")
    ax.set_ylabel("signatures (m)")
    ax.set_title("Succès de l'attaque HNP/LLL (vert = clé retrouvée)")
    for i, m in enumerate(ms):
        for j, b in enumerate(bs):
            ax.text(j, i, f"{m*b}", ha="center", va="center", fontsize=9,
                    color="black" if grid[i][j] else "white")
    fig.tight_layout()
    out = ROOT / "bench" / "hnp_heatmap.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=150)
    print("->", out)


if __name__ == "__main__":
    main()