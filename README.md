# Blockchain avec transactions signées ECDSA et EdDSA

Projet ARMO - M1 SSI (USTHB) - sujet de Dr Djamila Dahmani.
Blockchain minimale dont les transactions peuvent être signées en **ECDSA (secp256k1)** ou **EdDSA (Ed25519)**,
avec analyse des attaques sur les nonces et comparaison expérimentale.

## Architecture

```
blockchain-ecdsa-eddsa/
├── crypto/                    COUCHE CRYPTOGRAPHIQUE
│   ├── modarith.py            [M1] inverse, racine carrée, primalité, conversions     (FAIT)
│   ├── weierstrass.py         [M1] secp256k1 / P-256, loi de groupe, scalar_mult      (FAIT)
│   ├── edwards.py             [M1] Ed25519, formules unifiées, cofacteur, torsion     (FAIT)
│   ├── ecdlp.py               [M1] BSGS, Pollard rho, courbes jouets                  (FAIT)
│   ├── interface.py           contrat commun sign/verify
│   ├── fake_scheme.py         faux schéma pour que M4 avance tout de suite
│   ├── ecdsa.py               [M2] ECDSA + RFC 6979 + low-s + mode brut        (FAIT)
│   └── eddsa.py               [M3] EdDSA RFC 8032                              (FAIT)
├── chain/                     BLOCKCHAIN
│   ├── transaction.py         [M4] transactions signées ECDSA/EdDSA            (FAIT)
│   ├── merkle.py              [M4]
│   ├── block.py               [M4]
│   ├── pow.py                 [M4]
│   └── blockchain.py          [M4]
├── attacks/                   ANALYSE DE SÉCURITÉ
│   ├── nonce_reuse.py         [M5] récupération de clé si k est réutilisé      (FAIT)
│   ├── nonce_bias.py          [M5] HNP + LLL                                   (FAIT)
│   ├── lll.py                 [M5] réduction de réseau                         (FAIT)
│   ├── malleability.py        [M5] (r,s) -> (r,n-s) et low-s                   (FAIT)
│   └── replay.py              [M5 + M4] rejeu et nonce de compte               (FAIT)
├── bench/                     MESURES
│   ├── benchmark.py           [M5] temps, tailles, débit                       (FAIT)
│   ├── plot_benchmarks.py     [M5] graphiques                                  (FAIT)
│   └── bench_ecdlp.py         [M1] coût de l'ECDLP en fonction de n            (FAIT)
├── tests/                     un fichier de tests par module (pytest)
├── scripts/demo_member1.py    démonstration de la partie M1
├── gui.py                     interface graphique pédagogique (Tkinter)
├── docs/INTERFACES.md         interfaces figées (à lire en premier)
├── report/                    rapport (plan de la théorie fourni par M1)
├── .github/workflows/tests.yml  intégration continue (pytest à chaque push)
├── requirements.txt  pytest.ini  .gitignore
```

## Démarrage

### Python

```bash
python -m venv .venv && source .venv/bin/activate      # Windows : .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                                    # lancer tous les tests
python gui.py                                          # interface graphique
python scripts/demo_member1.py                         # démo du membre 1
python scripts/demo_member5.py                         # attaques, rejeu et contre-mesures
python bench/benchmark.py                              # temps, tailles, débit + graphiques
python bench/bench_ecdlp.py                            # coût de l'ECDLP
```

### uv (Recommended)

```bash
uv venv
uv pip install -r requirements.txt
uv run python -m pytest -q                             # lancer tous les tests
uv run python gui.py                                   # interface graphique
uv run python scripts/demo_member1.py                  # démo du membre 1
uv run python scripts/demo_member5.py                  # attaques, rejeu et contre-mesures
uv run python bench/benchmark.py                       # temps, tailles, débit + graphiques
uv run python bench/bench_ecdlp.py                     # coût de l'ECDLP
```

## Organisation Git

* Branche `main` protégée : **on ne pousse jamais directement dessus**.
* Une branche par membre : `m1-maths`, `m2-ecdsa`, `m3-eddsa`, `m4-chain`, `m5-attacks`.
* Petits commits, puis *pull request* relue par au moins une autre personne.
* Un module est terminé quand **ses tests passent** (vecteurs RFC 6979 / RFC 8032).
* Dans `tests/`, retirer le `pytest.skip(...)` de son fichier de tests quand le module est prêt.

## Répartition

| Membre | Rôle |
|---|---|
| 1 | Arithmétique modulaire, loi de groupe des 2 courbes, théorie (4a), ECDLP, cofacteur |
| 2 | ECDSA, RFC 6979, low-s, mode `k` imposé, comparaison avec une bibliothèque |
| 3 | EdDSA, RFC 8032, comparaison avec une bibliothèque |
| 4 | Blockchain : transactions, blocs, Merkle, preuve de travail, validation, nonce de compte |
| 5 | Attaques (nonce, malléabilité, rejeu), benchmarks, graphiques |
