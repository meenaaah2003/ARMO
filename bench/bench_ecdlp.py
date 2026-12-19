"""Coût de BSGS et de Pollard rho en fonction de la taille de n (courbes jouets). Écrit bench/ecdlp_results.csv."""
import sys, os, csv, statistics
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from crypto.ecdlp import find_toy_curve, bsgs, pollard_rho


def run(bit_sizes=(12, 14, 16, 18, 20), trials=5):
    rows = []
    for bits in bit_sizes:
        c = find_toy_curve(bits, seed=1)
        sb, sr = [], []
        for t in range(trials):
            k = (c.n * (t + 1)) // (trials + 2) + 1
            Q = k * c.G
            sb.append(bsgs(c, c.G, Q, c.n)[1])
            sr.append(pollard_rho(c, c.G, Q, c.n, seed=t)[1])
        rows.append((bits, c.n, int(c.n ** 0.5), statistics.mean(sb), statistics.mean(sr)))
        print(f"bits={bits:2d} n={c.n:8d} sqrt(n)={int(c.n ** 0.5):5d} BSGS~{statistics.mean(sb):8.0f} rho~{statistics.mean(sr):9.0f}")
    out = os.path.join(os.path.dirname(__file__), "ecdlp_results.csv")
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bits", "n", "sqrt_n", "bsgs_ops", "rho_ops"])
        w.writerows(rows)
    print("->", out)
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.loglog([r[1] for r in rows], [r[3] for r in rows], "o-", label="BSGS")
        plt.loglog([r[1] for r in rows], [r[4] for r in rows], "s-", label="Pollard rho")
        plt.loglog([r[1] for r in rows], [r[2] for r in rows], "k--", label="sqrt(n)")
        plt.xlabel("ordre n"); plt.ylabel("opérations de groupe"); plt.legend(); plt.grid(True, which="both", alpha=.3)
        plt.title("ECDLP : coût en racine de n")
        plt.savefig(os.path.join(os.path.dirname(__file__), "ecdlp_cost.png"), dpi=150)
        print("-> bench/ecdlp_cost.png")
    except ImportError:
        print("(matplotlib absent : pip install matplotlib pour le graphique)")


if __name__ == "__main__":
    run()
