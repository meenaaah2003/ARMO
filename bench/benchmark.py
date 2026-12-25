"""Benchmarks du projet (Membre 5).

Mesure les temps de génération, signature et vérification du code maison et
des bibliothèques de référence, les tailles d'objets, et le débit de validation
d'une blockchain mixte ECDSA/EdDSA.  Sorties CSV dans bench/.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from crypto import get_scheme
from chain.transaction import Transaction
from chain.blockchain import Blockchain


def _stats(samples_ms):
    return {
        "mean_ms": statistics.mean(samples_ms),
        "median_ms": statistics.median(samples_ms),
        "stdev_ms": statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0,
        "min_ms": min(samples_ms),
        "max_ms": max(samples_ms),
        "samples": len(samples_ms),
    }


def time_call(fn, number=10, repeats=7, warmup=True):
    """Exécute fn number fois par répétition et retourne des statistiques en ms."""
    if number < 1 or repeats < 1:
        raise ValueError("number et repeats doivent être >= 1")
    if warmup:
        fn()
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        for _ in range(number):
            fn()
        samples.append((time.perf_counter() - start) * 1000.0 / number)
    return _stats(samples)


def _row(implementation, scheme, operation, stats):
    row = {"implementation": implementation, "scheme": scheme, "operation": operation}
    row.update(stats)
    return row


def _custom_cases(message):
    cases = []
    for name in ("ecdsa", "eddsa"):
        scheme = get_scheme(name)
        sk, pk = scheme.keygen()
        sig = scheme.sign(sk, message)
        cases.append((
            "maison", name,
            lambda s=scheme: s.keygen(),
            lambda s=scheme, k=sk, m=message: s.sign(k, m),
            lambda s=scheme, p=pk, m=message, sg=sig: s.verify(p, m, sg),
        ))
    return cases


def _reference_cases(message):
    cases = []

    from ecdsa import SigningKey as ECDSASigningKey, SECP256k1
    from ecdsa.util import sigencode_string, sigdecode_string

    ref_sk = ECDSASigningKey.generate(curve=SECP256k1)
    ref_vk = ref_sk.get_verifying_key()
    ref_sig = ref_sk.sign(message, sigencode=sigencode_string)
    cases.append((
        "python-ecdsa", "ecdsa",
        lambda: ECDSASigningKey.generate(curve=SECP256k1),
        lambda: ref_sk.sign(message, sigencode=sigencode_string),
        lambda: ref_vk.verify(ref_sig, message, sigdecode=sigdecode_string),
    ))

    from nacl.signing import SigningKey as NaclSigningKey

    nacl_sk = NaclSigningKey.generate()
    nacl_vk = nacl_sk.verify_key
    nacl_sig = nacl_sk.sign(message).signature
    cases.append((
        "PyNaCl", "eddsa",
        lambda: NaclSigningKey.generate(),
        lambda: nacl_sk.sign(message),
        lambda: nacl_vk.verify(message, nacl_sig),
    ))
    return cases


def benchmark_signatures(number=10, repeats=7, message=b"benchmark message"):
    """Retourne les lignes de mesures pour keygen, sign et verify."""
    rows = []
    for implementation, scheme, keygen_fn, sign_fn, verify_fn in (
        _custom_cases(message) + _reference_cases(message)
    ):
        for operation, fn in (
            ("keygen", keygen_fn), ("sign", sign_fn), ("verify", verify_fn)
        ):
            rows.append(_row(
                implementation, scheme, operation,
                time_call(fn, number=number, repeats=repeats),
            ))
    return rows


def benchmark_sizes():
    """Tailles des clés et signatures, normalisées en octets bruts."""
    rows = []
    message = b"size check"
    for name in ("ecdsa", "eddsa"):
        scheme = get_scheme(name)
        sk, pk = scheme.keygen()
        sig = scheme.sign(sk, message)
        rows.append({
            "implementation": "maison", "scheme": name,
            "private_key_bytes": len(sk), "public_key_bytes": len(pk),
            "signature_bytes": len(sig),
        })

    from ecdsa import SigningKey, SECP256k1
    from ecdsa.util import sigencode_string
    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.get_verifying_key()
    sig = sk.sign(message, sigencode=sigencode_string)
    rows.append({
        "implementation": "python-ecdsa", "scheme": "ecdsa",
        "private_key_bytes": len(sk.to_string()),
        "public_key_bytes": len(vk.to_string("compressed")),
        "signature_bytes": len(sig),
    })

    from nacl.signing import SigningKey as NaclSigningKey
    nsk = NaclSigningKey.generate()
    nsig = nsk.sign(message).signature
    rows.append({
        "implementation": "PyNaCl", "scheme": "eddsa",
        "private_key_bytes": len(bytes(nsk)),
        "public_key_bytes": len(bytes(nsk.verify_key)),
        "signature_bytes": len(nsig),
    })
    return rows


def make_benchmark_chain(total_transactions):
    """Chaîne à un bloc, alternant ECDSA et EdDSA, pour mesurer validate_chain."""
    if total_transactions < 1:
        raise ValueError("total_transactions doit être >= 1")
    ecdsa = get_scheme("ecdsa")
    eddsa = get_scheme("eddsa")
    ecdsa_sk, ecdsa_pk = ecdsa.keygen(b"bench-ecdsa".ljust(32, b"\x00"))
    eddsa_sk, eddsa_pk = eddsa.keygen(b"bench-eddsa".ljust(32, b"\x00"))
    chain = Blockchain(
        difficulty=0,
        initial_balances={ecdsa_pk: 10**9, eddsa_pk: 10**9},
    )
    nonces = {ecdsa_pk: 0, eddsa_pk: 0}
    for i in range(total_transactions):
        if i % 2 == 0:
            scheme, sk, pk = ecdsa, ecdsa_sk, ecdsa_pk
            name = "ecdsa"
        else:
            scheme, sk, pk = eddsa, eddsa_sk, eddsa_pk
            name = "eddsa"
        tx = Transaction(
            sender=pk, recipient=b"recipient", amount=1,
            account_nonce=nonces[pk], timestamp=i, scheme=name,
        )
        tx.sign(sk)
        nonces[pk] += 1
        assert chain.add_transaction(tx)
    assert chain.mine_block() is not None
    return chain


def benchmark_throughput(block_sizes=(1, 10, 50), repeats=3):
    """Mesure validate_chain() pour des blocs mixtes de tailles croissantes."""
    rows = []
    for size in block_sizes:
        chain = make_benchmark_chain(size)
        assert chain.validate_chain()
        samples = []
        for _ in range(repeats):
            start = time.perf_counter()
            assert chain.validate_chain()
            samples.append((time.perf_counter() - start) * 1000.0)
        mean_ms = statistics.mean(samples)
        rows.append({
            "block_size": size,
            "schemes": "mixed",
            "transactions": size,
            "mean_ms": mean_ms,
            "median_ms": statistics.median(samples),
            "tx_per_second": size / (mean_ms / 1000.0),
            "trials": repeats,
        })
    return rows


def _write_csv(path, rows):
    path = Path(path)
    if not rows:
        raise ValueError("aucune ligne à écrire")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _metadata():
    versions = {"python": platform.python_version(), "platform": platform.platform()}
    for module_name in ("ecdsa", "nacl", "sympy", "matplotlib"):
        try:
            module = __import__(module_name)
            versions[module_name] = getattr(module, "__version__", "inconnue")
        except ImportError:
            versions[module_name] = None
    return versions


def run(output_dir=None, number=10, repeats=7, block_sizes=(1, 10, 50)):
    output_dir = Path(output_dir) if output_dir else ROOT / "bench"
    output_dir.mkdir(parents=True, exist_ok=True)

    timings = benchmark_signatures(number=number, repeats=repeats)
    sizes = benchmark_sizes()
    throughput = benchmark_throughput(block_sizes=block_sizes)

    _write_csv(output_dir / "results.csv", timings)
    _write_csv(output_dir / "sizes.csv", sizes)
    _write_csv(output_dir / "throughput.csv", throughput)
    with (output_dir / "metadata.json").open("w", encoding="utf-8") as handle:
        json.dump(_metadata(), handle, indent=2, ensure_ascii=False)

    try:
        from bench.plot_benchmarks import generate_all
        generate_all(output_dir)
    except ImportError as exc:
        print(f"(graphiques non générés : {exc})")

    print(f"{len(timings)} mesures -> {output_dir / 'results.csv'}")
    print(f"{len(sizes)} tailles -> {output_dir / 'sizes.csv'}")
    print(f"{len(throughput)} débits -> {output_dir / 'throughput.csv'}")
    return {
        "timings": timings,
        "sizes": sizes,
        "throughput": throughput,
    }


if __name__ == "__main__":
    run()
