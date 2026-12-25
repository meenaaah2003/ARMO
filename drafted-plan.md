# Plan de travail du projet
## Blockchain avec transactions signées EdDSA et ECDSA — Module ARMO, M1 SSI, USTHB

**Sujet proposé par :** Dr Djamila Dahmani
**Équipe :** 5 membres
**Langage conseillé :** Python
**Livrables :** code commenté + dépôt GitHub avec tests (vecteurs RFC 6979 et RFC 8032), rapport de 20 à 30 pages, démonstration orale de 15 à 20 minutes.

Ce document reprend la répartition proposée par un camarade, l'analyse et l'ajuste. Les durées sont exprimées en jours (J1, J2, ...) : à remplacer par des dates dès que la date de remise est connue.

## 1. Analyse de la répartition proposée

### Points positifs

- Le découpage suit les couches du projet : maths, signatures, blockchain, attaques.
- Le membre 4 n'est pas bloqué : il avance avec de fausses signatures.
- Chacun rédige la partie du rapport liée à son code, ce qui évite le rush final.

### Problèmes à corriger

- **Membre 1 = goulot d'étranglement.** Les membres 2 et 3 attendent ses calculs, et il doit gérer deux familles de courbes (Weierstrass pour secp256k1, Edwards tordue pour Ed25519). *Solution : figer les interfaces dès le jour 1 et utiliser une bibliothèque en attendant.*
- **Parties du sujet non attribuées :** étude théorique (4a), ECDLP (Pollard rho, Baby-Step Giant-Step), cofacteur et sous-groupes de petit ordre, arbre de Merkle, comparaison avec une bibliothèque de référence.
- **Membre 3 plus lourd qu'il n'y paraît :** SHA-512, clamping de la clé, encodage et décodage des points, vecteurs RFC 8032.
- **Membre 5 surchargé et en attente :** attaques, benchmarks et graphiques, mais rien à tester avant la fin des autres. L'attaque sur le biais de nonce (réseaux euclidiens, Hidden Number Problem) est la partie la plus difficile du projet.
- **Le membre 2 doit prévoir un mode vulnérable** (nonce k imposé) et l'option low-s, sinon le membre 5 ne peut rien démontrer.
- **Le membre 4 a des éléments cachés :** champ type de schéma, nonce de compte, protection contre le rejeu, sérialisation canonique.

## 2. Répartition ajustée

| N° | Rôle |
|----|------|
| 1 | Arithmétique modulaire, loi de groupe des 2 courbes, théorie (4a), ECDLP (Pollard, BSGS), cofacteur |
| 2 | ECDSA, RFC 6979, low-s, mode k imposé, comparaison avec une bibliothèque |
| 3 | EdDSA (hachage, clamping, encodage), RFC 8032, comparaison avec une bibliothèque |
| 4 | Blockchain : transactions, blocs, Merkle, preuve de travail, validation, type de schéma, nonce de compte |
| 5 | Attaques (nonce réutilisé, nonce biaisé, malléabilité, rejeu) et benchmarks avec graphiques |

## 3. Phase 0 : mise en place (J1 à J2, toute l'équipe)

À décider avant que chacun code, pour éviter le chaos à l'intégration.

```
crypto/
  modarith.py
  weierstrass.py
  edwards.py
  ecdsa.py
  eddsa.py
chain/
  transaction.py
  block.py
  merkle.py
  pow.py
  blockchain.py
attacks/
bench/
tests/
report/
```

- Un seul langage (Python), une branche par membre, pull requests, tests avec pytest.
- Interface commune : `sign(sk, msg)` renvoie des octets ; `verify(pk, msg, sig)` renvoie un booléen.
- Formats figés : clé publique secp256k1 en 33 octets (compressée), Ed25519 en 32 octets ; signature de 64 octets dans les deux cas (r‖s pour ECDSA, R‖S pour EdDSA).
- Attention à l'endianness : big-endian pour ECDSA/secp256k1, little-endian pour Ed25519.
- Code Weierstrass paramétrable par (p, a, b, G, n), utile pour tester sur d'autres courbes.

## 4. Phase 1 : socle (J3 à J7)

| N° | Tâches dans l'ordre | Critère « terminé » |
|----|---------------------|---------------------|
| 1 | 1. Inverse modulaire, pow, racine carrée modulaire (Tonelli-Shanks, ou formules directes selon p mod 4 et p mod 8).<br>2. Weierstrass : addition, doublement, point à l'infini, `scalar_mult` (double-and-add).<br>3. Edwards : addition unifiée, `scalar_mult`, encodage et décodage de point. | n·G = point à l'infini sur secp256k1 ; l·B = identité sur Ed25519 ; 2G conforme aux valeurs connues |
| 2 | Lire RFC 6979. Écrire le squelette ECDSA avec une bibliothèque en attendant le membre 1. | sign/verify tourne avec la bibliothèque |
| 3 | Lire RFC 8032 (section 5.1 et section 7.1). Même squelette avec une bibliothèque. | sign/verify tourne avec la bibliothèque |
| 4 | Transactions, blocs, hachage, chaînage, Merkle, preuve de travail, avec une fausse signature qui respecte l'interface. | Chaîne de 5 blocs validée de bout en bout |
| 5 | Attaque de réutilisation de nonce sur une bibliothèque ECDSA en choisissant k lui-même : k = (z₁ − z₂)/(s₁ − s₂) mod n, puis d = (s·k − z)/r mod n. | Clé privée retrouvée dans un script |

## 5. Phase 2 : implémentation from scratch (J8 à J15)

| N° | Tâches dans l'ordre |
|----|---------------------|
| 2 | 1. Génération de clés.<br>2. `sign(sk, msg, k=None)` avec k imposé possible (mode vulnérable).<br>3. Nonce déterministe RFC 6979 (HMAC-SHA256).<br>4. `verify`.<br>5. Option low-s.<br>6. Comparaison avec la bibliothèque de référence.<br>**Note :** les vecteurs de l'annexe A.2 de la RFC 6979 sont sur des courbes NIST (par exemple P-256), pas sur secp256k1. D'où l'intérêt d'un code paramétrable ; pour secp256k1, comparer avec une bibliothèque. |
| 3 | 1. Génération de clés (SHA-512, clamping).<br>2. sign : r = H(prefix‖M), R = r·B, k = H(R‖A‖M), S = r + k·a mod l.<br>3. `verify`, avec contrôle S < l.<br>4. Vecteurs de la RFC 8032 section 7.1.<br>5. Comparaison avec la bibliothèque. |
| 1 | 1. Théorie 4a : structures algébriques, preuves de correction des deux vérifications.<br>2. ECDLP : BSGS et Pollard rho sur une courbe jouet (ordre de 2²⁰ à 2³⁰ environ), mesure du coût en √n.<br>3. Cofacteur et sous-groupes de petit ordre. |
| 4 | 1. Champ `scheme` dans la transaction.<br>2. Nonce de compte et vérification du solde.<br>3. Sérialisation canonique (les octets signés doivent être identiques partout).<br>4. Validation complète : liens de hachage, racine de Merkle, preuve de travail, signatures, nonces. |
| 5 | 1. Attaque sur le biais de nonce (réseaux euclidiens, Hidden Number Problem) : à commencer tôt.<br>2. Malléabilité (r, s) vers (r, n − s).<br>3. Squelette des benchmarks sur les bibliothèques. |

## 6. Phase 3 : intégration (J16 à J19)

- Le membre 4 remplace les fausses signatures par celles des membres 2 et 3.
- Test mixte : une même chaîne avec des transactions ECDSA et EdDSA.
- Tests négatifs : signature falsifiée, mauvais scheme, nonce de compte rejoué : tout doit être rejeté.
- Le membre 5 branche ses attaques sur le vrai code ECDSA.

## 7. Phase 4 : sécurité et mesures (J20 à J24)

### Membre 5

- Attaque du nonce réutilisé, puis du nonce biaisé, avec résultats.
- Malléabilité, puis contre-mesure low-s.
- Rejeu de transaction, puis protection par nonce de compte (avec le membre 4).
- Discussion : résistance d'EdDSA (nonce déterministe dérivé de la clé et du message) et canaux auxiliaires.
- Benchmarks : temps de génération, signature et vérification ; tailles des clés et signatures ; débit de validation d'un bloc. Graphiques sur le code maison et sur les bibliothèques.

### Membres 2 et 3

- Aide aux benchmarks et correction des bugs.

## 8. Phase 5 : rapport et démo (J25 à J30)

### Rapport (20 à 30 pages)

| Partie | Pages | Responsable |
|--------|-------|-------------|
| Introduction, contexte | 2 | 4 |
| Théorie (courbes, ECDLP, preuves) | 6 à 7 | 1 |
| ECDSA et EdDSA (conception, implémentation) | 5 à 6 | 2 et 3 |
| Blockchain | 3 à 4 | 4 |
| Analyse de sécurité | 5 à 6 | 5 |
| Évaluation expérimentale | 3 à 4 | 5 |
| Conclusion | 1 | Tous |

Une personne relit l'ensemble pour l'homogénéité (notations, style, références).

### Démonstration orale (15 à 20 minutes)

| Étape | Contenu | Durée |
|-------|---------|-------|
| 1 | Rappel du contexte et de l'architecture | 2 min |
| 2 | Signature et vérification ECDSA/EdDSA avec les vecteurs RFC | 3 min |
| 3 | Chaîne mixte valide, puis transaction falsifiée rejetée | 4 min |
| 4 | Attaque en direct : nonce réutilisé, clé privée retrouvée | 4 min |
| 5 | Malléabilité, rejeu, contre-mesures | 2 min |
| 6 | Graphiques de performance et conclusion | 3 min |

## 9. Jalons de suivi

| Jalon | Condition |
|-------|-----------|
| J2 | Dépôt créé, interfaces et formats figés |
| J7 | Maths livrées, blockchain avec fausses signatures, première attaque fonctionnelle |
| J15 | ECDSA et EdDSA passent leurs vecteurs de test |
| J19 | Intégration terminée, chaîne mixte valide |
| J24 | Attaques et benchmarks terminés |
| J30 | Rapport final et démo répétée |

## 10. Risques à surveiller

- **Membre 1 en retard :** les membres 2 et 3 continuent avec la bibliothèque, sans être bloqués.
- **Sérialisation différente entre signataire et vérificateur :** cause n°1 des signatures « invalides ».
- **Biais de nonce trop difficile :** prévoir un plan B (version simplifiée avec peu de bits de biais).
- **Intégration tardive :** faire des tests d'intégration à chaque jalon, pas seulement à la fin.