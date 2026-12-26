# Security Analysis

**Member 5**

## 1. ECDSA Nonce Reuse

Two ECDSA signatures $(r, s_1)$ and $(r, s_2)$ on the hashes $z_1$ and $z_2$ that have the same $r$ used the same nonce $k$, up to sign. When the nonce is identical, the equations

$$
s_1 k = z_1 + r d, \qquad s_2 k = z_2 + r d \pmod n
$$

give

$$
k = \frac{z_1 - z_2}{s_1 - s_2} \bmod n, \qquad
d = \frac{s_1 k - z_1}{r} \bmod n.
$$

The `attacks/nonce_reuse.py` module applies these formulas and handles low-s signatures. Low-s normalization may have replaced either $s_i$ with $n - s_i$. The attack therefore tries all four sign combinations and validates the candidate $d$ against both signatures and, if provided, against the public key $Q = dG$. The tests recover the key both from raw signatures and from the default low-s signatures. Low-s therefore does not protect against nonce reuse.

## 2. Biased Nonces and the Hidden Number Problem

We assume that every nonce is small: $k_i < B = 2^{\text{qlen} - b}$, meaning that its $b$ most significant bits are known to be zero. From

$$
s_i k_i = z_i + r_i d \pmod n
$$

we deduce, with $a_i = r_i s_i^{-1} \bmod n$ and $b_i = z_i s_i^{-1} \bmod n$,

$$
a_i d + b_i \equiv k_i \pmod n, \qquad |k_i| < B.
$$

This is an instance of the Hidden Number Problem. The `attacks/nonce_bias.py` module builds a lattice using Kannan's embedding. With $m$ signatures, the basis contains the rows $n^2 e_i$, followed by the rows formed from the values $n a_i$ and $n b_i$, with coordinates $B$ and $nB$ to balance the terms. An integer linear combination of the rows yields $(n k_i, B d, nB)$, and LLL searches for this short vector. The candidates for $d$ are extracted from the final coordinates, then verified by recomputing the nonces and $dG$.

The implementation uses SymPy's exact LLL. The tests use 12 signatures whose 32 most significant nonce bits are zero and recover the key; trials with 20 signatures and 16 zero bits also succeed. The attack is deliberately run on raw signatures (`low_s=False`): low-s masks the sign of $s$ and is not a protection against a biased nonce.

**Limitations.** There must be enough signatures for the known information, $m \times b$ bits, to exceed the size of $n$, and LLL reduction becomes more expensive as the dimension grows. The project therefore uses an educational attack with a strong bias and a small lattice, which illustrates the real risk but is not an attack optimized for large-scale use.

## 3. Malleability

Without the low-s constraint, $(r, s)$ and $(r, n - s)$ are both valid. The `attacks/malleability.py` experiment checks this with `verify(..., low_s=False)`, then shows that the default verification rejects the high-s form. The twin signature changes the signature bytes, and therefore the transaction hash, even though it signs the same message. The low-s countermeasure requires $s \leq n/2$ and eliminates this transformation.

## 4. Transaction Replay

A valid transaction that has already been included can be submitted again. The blockchain enforces a strictly increasing account nonce: after an account's first transaction (nonce `0`) is included, the expected nonce is `1`, while the replayed transaction still carries `0`. `attempt_replay` checks that the second submission is rejected with the error « Nonce incorrect » (incorrect nonce) and that the balance and nonce remain unchanged.

This protection is limited to a single chain. Two networks sharing the same accounts and states could accept the same transaction; a chain identifier included in the signed bytes would then be necessary.

## 5. EdDSA Resilience

Ed25519 derives its nonce from $\text{SHA-512}(\text{prefix} \,\|\, \text{message})$. Signing therefore does not depend on a random number generator, so a failing or repeating generator cannot cause nonce reuse. The tests check that signatures are deterministic and use the RFC test vectors. This resilience does not cover implementation faults, hashing errors or side channels. Python arithmetic is not constant-time; a production implementation should use constant-time primitives and an audited library.
