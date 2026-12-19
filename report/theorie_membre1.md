# Partie théorique (4a) - plan et preuves à rédiger (MEMBRE 1)

## 1. Corps finis et courbes
* F_p, groupe multiplicatif, symbole de Legendre, racine carrée modulaire (cas p = 3 mod 4, p = 5 mod 8, Tonelli-Shanks).
* Weierstrass : y^2 = x^3 + ax + b (secp256k1 : a = 0, b = 7). Discriminant non nul.
* Edwards tordue : -x^2 + y^2 = 1 + d x^2 y^2 (Ed25519). Équivalence birationnelle avec la courbe de Montgomery (Curve25519).

## 2. Loi de groupe
* Weierstrass : corde-tangente, point à l'infini, cas P = Q, P = -P ; formules affines, puis jacobiennes (une seule inversion).
* Edwards : formule unifiée ; **complétude** (démonstration : si d n'est pas un carré et a en est un, 1 +- d x1 x2 y1 y2 != 0).
* Multiplication scalaire : double-and-add, échelle de Montgomery, coût O(log k).
* Ordre du groupe, ordre du point de base, cofacteur (secp256k1 : h = 1 ; Ed25519 : h = 8), théorème de Hasse.

## 3. ECDLP
* Définition, difficulté ; algorithmes génériques BSGS et rho de Pollard, coût O(sqrt(n)) ~ 2^128 pour n ~ 2^256.
* Résultats expérimentaux (bench/bench_ecdlp.py) : courbe du coût en fonction de n.

## 4. Preuves de correction des vérifications
**ECDSA.** Signature : r = x(kG) mod n, s = k^-1 (z + r d) mod n. Vérification : u1 = z s^-1, u2 = r s^-1 (mod n) ;
u1 G + u2 Q = s^-1 (z + r d) G = k G = R, donc x(R) = r.  (Utilise Q = dG et n*G = O.)

**EdDSA.** Signature : R = rB, k = H(R, A, M), S = r + k a mod l. Vérification : S B = (r + k a) B = rB + k (aB) = R + k A.
Version avec cofacteur : 8 S B = 8 R + 8 k A (rend la vérification robuste aux composantes de petit ordre).

## 5. Cofacteur, sous-groupes de petit ordre, malléabilité
* Points de torsion d'ordre 2, 4, 8 sur Ed25519 (crypto/edwards.py : `find_torsion_point`).
* Pourquoi B + T (T de torsion) n'est pas dans le sous-groupe premier et comment le cofacteur 8 neutralise ce problème.
* Malléabilité ECDSA : (r, s) et (r, n - s) sont toutes deux valides -> contre-mesure low-s (liaison avec le membre 5).
