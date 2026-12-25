from bench.benchmark import (
    benchmark_sizes,
    make_benchmark_chain,
    time_call,
)


def test_time_call_returns_positive_statistics():
    stats = time_call(lambda: sum(range(100)), number=2, repeats=2)
    assert set(stats) == {
        "mean_ms", "median_ms", "stdev_ms", "min_ms", "max_ms", "samples"
    }
    assert stats["samples"] == 2
    assert stats["mean_ms"] >= 0
    assert stats["min_ms"] <= stats["mean_ms"] <= stats["max_ms"]


def test_size_table_uses_raw_signature_lengths():
    rows = benchmark_sizes()
    by_key = {(r["implementation"], r["scheme"]): r for r in rows}
    assert by_key[("maison", "ecdsa")]["signature_bytes"] == 64
    assert by_key[("maison", "eddsa")]["signature_bytes"] == 64
    assert by_key[("python-ecdsa", "ecdsa")]["signature_bytes"] == 64
    assert by_key[("PyNaCl", "eddsa")]["signature_bytes"] == 64
    assert by_key[("maison", "ecdsa")]["public_key_bytes"] == 33
    assert by_key[("maison", "eddsa")]["public_key_bytes"] == 32


def test_benchmark_chain_is_mixed_and_valid():
    chain = make_benchmark_chain(4)
    assert chain.validate_chain()
    schemes = {tx.scheme for tx in chain.chain[1].transactions}
    assert schemes == {"ecdsa", "eddsa"}
    assert len(chain.chain[1].transactions) == 4
