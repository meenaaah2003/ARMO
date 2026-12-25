# Évaluation expérimentale

**Membre 5**

## 1. Méthodologie

Le script `bench/benchmark.py` mesure :

- la génération de clés, la signature et la vérification pour le code maison ECDSA/EdDSA, `python-ecdsa` et PyNaCl ;
- les tailles de clés et de signatures en représentation brute ;
- le débit de `validate_chain()` sur des blocs mixtes ECDSA/EdDSA de 1, 10 et 50 transactions.

Chaque mesure de temps effectue 10 appels par répétition, avec 7 répétitions après échauffement. Les résultats détaillés sont dans `bench/results.csv`, `bench/sizes.csv` et `bench/throughput.csv` ; les graphiques sont `bench/timings.png`, `bench/sizes.png` et `bench/throughput.png`. L'environnement enregistré est Python 3.15.3 sous Windows 11, avec `python-ecdsa` 0.19.2, PyNaCl 1.6.2 et SymPy 1.14.0.

Les signatures de référence ECDSA sont encodées en `r ‖ s` brut pour être comparées aux 64 octets du projet. Les clés publiques ECDSA sont compressées sur 33 octets.

## 2. Temps des opérations

Temps moyen en millisecondes (extrait de `bench/results.csv`) :

| Implémentation | Schéma | keygen | sign | verify |
|---|---:|---:|---:|---:|
| maison | ECDSA | 13,74 | 3,51 | 6,59 |
| maison | EdDSA | 2,94 | 5,49 | 11,72 |
| python-ecdsa | ECDSA | 0,85 | 0,98 | 3,92 |
| PyNaCl | EdDSA | 0,07 | 0,05 | 0,16 |

Le code maison est volontairement pédagogique : opérations de courbe en Python, contrôles explicites et absence d'optimisations bas niveau. Les bibliothèques de référence utilisent du code optimisé et, pour PyNaCl, du code natif. L'écart de performance est donc attendu et ne remet pas en cause la correction des vecteurs RFC.

ECDSA maison est plus rapide en signature qu'EdDSA maison dans ces mesures, tandis que la vérification EdDSA est plus coûteuse. Cela reflète l'implémentation Python et les tailles de scalaires, pas une hiérarchie générale entre les deux familles.

## 3. Tailles

| Implémentation | Schéma | clé privée | clé publique | signature |
|---|---:|---:|---:|---:|
| maison | ECDSA | 32 | 33 | 64 |
| maison | EdDSA | 32 | 32 | 64 |
| python-ecdsa | ECDSA | 32 | 33 | 64 |
| PyNaCl | EdDSA | 32 | 32 | 64 |

Les signatures sont de même taille dans les deux schémas. Ed25519 utilise une clé publique de 32 octets, contre 33 octets pour secp256k1 compressée. Une signature ECDSA DER serait de longueur variable ; la forme brute fixe de 64 octets est utilisée par la blockchain.

## 4. Débit de validation

La chaîne de mesure alterne ECDSA et EdDSA, avec une difficulté nulle pour isoler le coût des signatures et de la validation. Chaque mesure valide la chaîne complète depuis le bloc de genèse.

| Transactions dans le bloc | Temps moyen (ms) | Débit (tx/s) |
|---:|---:|---:|
| 1 | 8,14 | 122,8 |
| 10 | 91,65 | 109,1 |
| 50 | 456,97 | 109,4 |

Le coût est presque linéaire en nombre de transactions. Le débit se stabilise autour de 110 transactions par seconde dans cet environnement. Cette valeur inclut la vérification cryptographique, le rejeu des soldes et des nonces, le chaînage et les hashes ; elle n'inclut pas le minage, volontairement fixé à une difficulté nulle.

## 5. Limites

Les temps varient selon la machine, la charge et la version de Python. Les bibliothèques de référence ne suivent pas exactement le même chemin de code que le projet (par exemple la gestion interne des nonces et le format de sérialisation). Les mesures restent utiles pour comparer des ordres de grandeur et pour vérifier que la validation de la chaîne reste pratique sur des blocs pédagogiques.
