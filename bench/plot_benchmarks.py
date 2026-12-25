"""Génère les graphiques des benchmarks à partir des CSV (Membre 5)."""
from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def _read_csv(path):
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def plot_timings(output_dir):
    rows = _read_csv(Path(output_dir) / "results.csv")
    labels = sorted({f"{r['implementation']} / {r['scheme']}" for r in rows})
    operations = ["keygen", "sign", "verify"]
    values = defaultdict(dict)
    for r in rows:
        values[f"{r['implementation']} / {r['scheme']}"][r["operation"]] = float(r["mean_ms"])

    x = range(len(labels))
    width = 0.25
    fig, ax = plt.subplots(figsize=(10, 5))
    for offset, op in enumerate(operations):
        positions = [i + (offset - 1) * width for i in x]
        heights = [max(values[label].get(op, 1e-9), 1e-9) for label in labels]
        ax.bar(positions, heights, width, label=op)
    ax.set_yscale("log")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_ylabel("temps moyen par opération (ms, échelle log)")
    ax.set_title("Coût des opérations cryptographiques")
    ax.legend()
    ax.grid(True, axis="y", which="both", alpha=0.3)
    fig.tight_layout()
    path = Path(output_dir) / "timings.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def plot_sizes(output_dir):
    rows = _read_csv(Path(output_dir) / "sizes.csv")
    labels = [f"{r['implementation']} / {r['scheme']}" for r in rows]
    fields = [
        ("private_key_bytes", "clé privée"),
        ("public_key_bytes", "clé publique"),
        ("signature_bytes", "signature"),
    ]
    x = range(len(labels))
    width = 0.25
    fig, ax = plt.subplots(figsize=(10, 5))
    for offset, (field, title) in enumerate(fields):
        positions = [i + (offset - 1) * width for i in x]
        ax.bar(positions, [int(r[field]) for r in rows], width, label=title)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_ylabel("taille (octets)")
    ax.set_title("Tailles des clés et des signatures")
    ax.legend()
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    path = Path(output_dir) / "sizes.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def plot_throughput(output_dir):
    rows = _read_csv(Path(output_dir) / "throughput.csv")
    sizes = [int(r["block_size"]) for r in rows]
    rates = [float(r["tx_per_second"]) for r in rows]
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(sizes, rates, "o-")
    ax.set_xlabel("transactions dans le bloc")
    ax.set_ylabel("transactions validées par seconde")
    ax.set_title("Débit de validation d'un bloc mixte ECDSA/EdDSA")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    path = Path(output_dir) / "throughput.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def generate_all(output_dir):
    output_dir = Path(output_dir)
    return [
        plot_timings(output_dir),
        plot_sizes(output_dir),
        plot_throughput(output_dir),
    ]


if __name__ == "__main__":
    import sys
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
    print(*generate_all(target), sep="\n")
