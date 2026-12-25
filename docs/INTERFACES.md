# Interfaces figées (à respecter par tous)

## 1. Ce que le membre 1 fournit aux autres

### `crypto/modarith.py`
| Fonction | Rôle |
|---|---|
| `inv_mod(a, m)` | inverse modulaire (lève `ValueError` si non inversible) |
| `sqrt_mod(a, p)` | racine carrée modulo p premier (lève `ValueError` si non-résidu) |
| `legendre(a, p)` | symbole de Legendre |
| `is_probable_prime`, `next_prime`, `factorize_small` | utilitaires |
| `int_to_bytes_be/le`, `int_from_bytes_be/le` | conversions (BE pour ECDSA, LE pour EdDSA) |

### `crypto/weierstrass.py` (pour ECDSA - membre 2)
```python
from crypto.weierstrass import SECP256K1, P256      # P256 : vecteurs RFC 6979 (annexe A.2.5)
C = SECP256K1
G, n = C.G, C.n
Q = d * G                         # multiplication scalaire (jacobienne par défaut)
R = C.double_scalar_mult(u1, G, u2, Q)   # u1*G + u2*Q  (vérification)
R.x, R.y, R.is_infinity
C.encode_point(Q)   # 33 octets compressés
C.decode_point(b)   # lève ValueError si point invalide
```

### `crypto/edwards.py` (pour EdDSA - membre 3)
```python
from crypto.edwards import ED25519
E = ED25519
B, l = E.B, E.l
A = a * B ; R = r * B ; P = R + k * A       # EdPoint : +, -, *, ==
E.encode_point(A)                           # 32 octets (RFC 8032, 5.1.2)
E.decode_point(b)                           # lève ValueError si invalide (RFC 8032, 5.1.3)
E.is_in_prime_subgroup(P) ; E.is_small_order(P)   # contrôles de cofacteur
E.scalar_mult(8, P)                         # vérification "avec cofacteur"
```

### `crypto/ecdsa.py` (membre 2)
```python
from crypto.ecdsa import SECP256K1, P256
sign(d, msg, k=None, low_s=True, curve=SECP256K1)
verify(Q, msg, sig, low_s=True, curve=SECP256K1)
generate_k(d, msg, curve=SECP256K1)
```
`low_s=False` est le mode vulnérable réservé aux démonstrations (signature brute et
vérification de la forme haute). Les vecteurs RFC 6979 officiels utilisent `curve=P256`.

### `crypto/ecdlp.py` (pour le membre 5 et le rapport)
`find_toy_curve(bits, seed)`, `bsgs(curve, P, Q, order)`, `pollard_rho(curve, P, Q, order, seed)` -> `(k, opérations)`.

### `attacks/` (membre 5)
- `nonce_reuse.recover_private_key(r, s1, z1, s2, z2, n, public_key=None)` gère low-s.
- `nonce_bias.collect_biased_signatures(...)` et `recover_private_key(...)` : HNP + LLL.
- `malleability.flip_s(r, s, n)`.
- `replay.attempt_replay(chain, tx)`.
- `bench/benchmark.py` écrit `results.csv`, `sizes.csv`, `throughput.csv` et les graphiques.

## 2. Interface de signature (tous les schémas)
Voir `crypto/interface.py` : `keygen`, `public_key`, `sign`, `verify`.
Formats : sk 32 o ; pk 33 o (ECDSA) / 32 o (EdDSA) ; signature 64 o. Le champ `scheme` d'une transaction vaut `"ecdsa"` ou `"eddsa"`.
`crypto.get_scheme("fake" | "ecdsa" | "eddsa")` existe pour les tests d'interface, mais `"fake"` est refusé par les transactions et la blockchain de production.

## 3. Conventions
* ECDSA : entiers en **big-endian** ; EdDSA : **little-endian**.
* `verify` ne lève jamais d'exception sur une signature mal formée : il retourne `False`.
* Un module est « terminé » seulement quand ses tests (vecteurs RFC) passent.
