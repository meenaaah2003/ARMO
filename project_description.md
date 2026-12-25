# Blockchain with EdDSA and ECDSA-Signed Transactions

**ARMO M1 SSI • Project description**

Project description proposed by Dr Djamila Dahmani • Module: ARMO M1 SSI
(Edwards-Curve Digital Signature Algorithm / Elliptic Curve Digital Signature Algorithm)

## 1. Context and motivation

A blockchain is a distributed ledger whose integrity relies on two primitives: hash functions (block chaining, Merkle trees) and digital signatures (authentication and non-repudiation of transactions).

Bitcoin and Ethereum use ECDSA on the secp256k1 curve, while other systems (Solana, Cardano, Stellar) use EdDSA on the Ed25519 curve.

This project proposes designing a minimal blockchain whose transactions can be signed with either of these schemes, in order to compare their mathematical foundations, their performance and their robustness against implementation errors.

## 2. Objectives

- Understand and implement elliptic curve arithmetic over a finite field.
- Implement and compare ECDSA and EdDSA.
- Build a simplified blockchain (transactions, blocks, proof of work, chain validation).
- Analyze classic attacks on signatures, in particular those related to nonce management.

## 3. Mathematical foundations to study

The project builds on elliptic curve arithmetic over `F_p` and on the two signature schemes derived from it.

### Elliptic curves

- Finite fields `F_p`, Weierstrass curves (secp256k1: y² = x³ + 7) and twisted Edwards curves (Ed25519: −x² + y² = 1 + d·x²y²).
- Group law, scalar multiplication (double-and-add), order of the group and of the base point.
- The elliptic curve discrete logarithm problem (ECDLP) and its hardness (Pollard's ρ algorithm, Baby-Step Giant-Step).

The unified and complete addition formulas of Edwards curves avoid special cases in the implementation.

### Other notions

- Hash functions (SHA-256, SHA-512), Merkle trees.
- Cofactor, small-order subgroups, signature malleability.

## 4. Required work

The work proceeds in five stages, from theoretical study to experimental evaluation.

### a. Theoretical study

Write a synthesis of the algebraic structures used and of the correctness proofs of the two verification schemes.

### b. Implementation of the cryptographic layer

Modular arithmetic, curve operations, key generation, signing and verification for ECDSA and EdDSA (first from scratch for understanding, then compared with a reference library).

### c. Implementation of the blockchain

- Transaction structure (sender = public key, recipient, amount, nonce/timestamp, signature);
- Blocks, hashing, chaining and Merkle root;
- Simple proof of work and full chain validation;
- Support for both signature types in the same network ("scheme type" field in the transaction).

### d. Security analysis

- Demonstration of the nonce reuse or nonce bias attack on ECDSA (private key recovery);
- Discussion of the malleability of (r, s) and of the "low-s" countermeasure;
- Transaction replay attack and protection through an account nonce;
- Discussion of EdDSA's resistance to nonce faults and to side-channel attacks.

### e. Experimental evaluation

Comparison of key generation, signing and verification times, of key and signature sizes, and of block validation throughput.

## 5. Deliverables

- Commented source code and GitHub repository, with unit tests (RFC 6979 and RFC 8032 test vectors).
