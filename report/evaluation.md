# Experimental Evaluation

**Member 5**

## 1. Methodology

The `bench/benchmark.py` script measures:

- key generation, signing and verification for our in-house ECDSA/EdDSA code, `python-ecdsa` and PyNaCl;
- key and signature sizes in raw representation;
- the throughput of `validate_chain()` on mixed ECDSA/EdDSA blocks of 1, 10 and 50 transactions.

Each timing measurement performs 10 calls per repetition, with 7 repetitions after warm-up. Detailed results are in `bench/results.csv`, `bench/sizes.csv` and `bench/throughput.csv`; the plots are `bench/timings.png`, `bench/sizes.png` and `bench/throughput.png`. The recorded environment is Python 3.15.3 on Windows 11, with `python-ecdsa` 0.19.2, PyNaCl 1.6.2 and SymPy 1.14.0.

The reference ECDSA signatures are encoded as raw $r \,\|\, s$ so that they can be compared with the project's 64-byte signatures. ECDSA public keys are compressed to 33 bytes.

## 2. Operation Timings

Mean time in milliseconds (excerpt from `bench/results.csv`):

| Implementation | Scheme | keygen | sign | verify |
|---|---|---:|---:|---:|
| in-house | ECDSA | 13.74 | 3.51 | 6.59 |
| in-house | EdDSA | 2.94 | 5.49 | 11.72 |
| python-ecdsa | ECDSA | 0.85 | 0.98 | 3.92 |
| PyNaCl | EdDSA | 0.07 | 0.05 | 0.16 |

The in-house code is deliberately educational: curve operations written in Python, explicit checks and no low-level optimizations. The reference libraries use optimized code and, in PyNaCl's case, native code. The performance gap is therefore expected and does not call into question the correctness established by the RFC test vectors.

In these measurements, in-house ECDSA signs faster than in-house EdDSA, while EdDSA verification is more expensive. This reflects the Python implementation and the scalar sizes, not a general ranking of the two families.

## 3. Sizes

Sizes in bytes:

| Implementation | Scheme | Private key | Public key | Signature |
|---|---|---:|---:|---:|
| in-house | ECDSA | 32 | 33 | 64 |
| in-house | EdDSA | 32 | 32 | 64 |
| python-ecdsa | ECDSA | 32 | 33 | 64 |
| PyNaCl | EdDSA | 32 | 32 | 64 |

Signatures are the same size in both schemes. Ed25519 uses a 32-byte public key, compared with 33 bytes for compressed secp256k1. A DER-encoded ECDSA signature would have a variable length; the blockchain uses the fixed 64-byte raw form.

## 4. Validation Throughput

The benchmark chain alternates between ECDSA and EdDSA, with zero difficulty to isolate the cost of signatures and validation. Each measurement validates the complete chain starting from the genesis block.

| Transactions in the block | Mean time (ms) | Throughput (tx/s) |
|---:|---:|---:|
| 1 | 8.14 | 122.8 |
| 10 | 91.65 | 109.1 |
| 50 | 456.97 | 109.4 |

The cost is almost linear in the number of transactions. Throughput stabilizes at around 110 transactions per second in this environment. This figure includes cryptographic verification, the replay of balances and nonces, block chaining and hashing; it does not include mining, which is deliberately set to zero difficulty.

## 5. Limitations

Timings vary with the machine, its load and the Python version. The reference libraries do not follow exactly the same code path as the project (for example, in their internal nonce handling and serialization format). The measurements are nevertheless useful for comparing orders of magnitude and for checking that chain validation remains practical on educational-scale blocks.
