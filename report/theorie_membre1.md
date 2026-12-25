# Théorie : courbes elliptiques, ECDLP et signatures

**Membre 1 — synthèse théorique (partie 4a)**

## 1. Corps finis et courbes elliptiques

On travaille sur un corps fini premier `F_p = Z/pZ`, avec `p` premier impair. Le groupe multiplicatif `F_p*` est cyclique d'ordre `p-1`. Pour un élément non nul `a`, le symbole de Legendre est

\[
\left(\frac{a}{p}\right) = a^{(p-1)/2} \bmod p \in \{1,-1\},
\]

et `a` est un carré modulo `p` si et seulement si ce symbole vaut `1`. Le calcul d'une racine carrée utilise trois cas : `p ≡ 3 mod 4` (exponentiation), `p ≡ 5 mod 8` (formule d'Atkin, cas d'Ed25519) et `p ≡ 1 mod 8` (Tonelli-Shanks). Ces routines sont implémentées dans `crypto/modarith.py`.

Une courbe de Weierstrass courte sur `F_p` est

\[
E: y^2 = x^3 + ax + b, \qquad 4a^3 + 27b^2 \not\equiv 0 \pmod p.
\]

Ses points, plus le point à l'infini `O`, forment un groupe abélien fini. Pour secp256k1, `p = 2^256 - 2^32 - 977`, `a = 0`, `b = 7` ; l'ordre du groupe est le nombre premier `n` de 256 bits. Le cofacteur vaut `h = 1`.

Une courbe d'Edwards tordue est

\[
-x^2 + y^2 = 1 + d x^2 y^2, \qquad d = -\frac{121665}{121666} \pmod p,
\]

avec `p = 2^255 - 19`. Le neutre est `(0,1)`. Pour Ed25519, l'ordre du groupe est `8l`, où `l = 2^252 + 27742317777372353535851937790883648493` est premier et `h = 8`.

## 2. Loi de groupe

### Weierstrass

Pour `P = (x_1,y_1)` et `Q = (x_2,y_2)` avec `P ≠ ±Q`, la corde donne

\[
\lambda = \frac{y_2-y_1}{x_2-x_1},\quad
x_3 = \lambda^2-x_1-x_2,\quad
y_3 = \lambda(x_1-x_3)-y_1.
\]

Pour `P = Q`, on remplace `λ` par la pente de la tangente `(3x_1^2+a)/(2y_1)`. Les cas `P = O`, `Q = O`, `P = -Q` et `y = 0` sont traités séparément. Le code fournit une version affine lisible et une version jacobienne `(X,Y,Z) ↔ (X/Z^2,Y/Z^3)`, qui n'effectue qu'une inversion à la fin de la multiplication scalaire.

### Edwards

La formule unifiée est

\[
x_3 = \frac{x_1y_2+x_2y_1}{1+d x_1x_2y_1y_2},\qquad
y_3 = \frac{y_1y_2+x_1x_2}{1-d x_1x_2y_1y_2}.
\]

Comme `-1` est un carré modulo `p` et que `d` n'en est pas un, les dénominateurs ne s'annulent jamais : la formule est complète et sert aussi pour `P = Q`, `P = -P` et le neutre. L'implémentation rapide utilise les coordonnées étendues `(X,Y,Z,T)` de la RFC 8032, avec `x = X/Z`, `y = Y/Z`, `T = XY/Z`.

### Multiplication scalaire

L'algorithme double-and-add calcule `kP` en `O(log k)` opérations de groupe. Une échelle de Montgomery est aussi fournie pour illustrer une contre-mesure logicielle aux canaux auxiliaires. En Python, elle n'est cependant pas réellement à temps constant : les entiers de taille variable et les branches de l'interpréteur peuvent fuiter du temps.

## 3. Ordre, cofacteur et sous-groupes de petit ordre

Pour tout point `P`, le théorème de Lagrange donne `(#E)P = O`. Sur Ed25519, `#E = 8l`. Le sous-groupe engendré par la base `B` est d'ordre premier `l`. Les points de torsion vérifient `8T = O` et peuvent avoir pour ordre `1, 2, 4` ou `8`.

Un point quelconque n'appartient pas forcément à `<B>`. Le contrôle `lP = O` teste l'appartenance au sous-groupe premier ; `8P = O` teste la torsion. La vérification Ed25519 du projet rejette les clés et les `R` hors du sous-groupe premier et les clés de petit ordre, ce qui est plus strict que la seule équation de vérification.

Pour ECDSA sur secp256k1, le cofacteur vaut `1` : tout point non nul est d'ordre `n`.

## 4. Problème du logarithme discret

Étant donnés `P` et `Q = kP`, le problème ECDLP consiste à retrouver `k`. Sur une courbe générique d'ordre `n`, les meilleurs algorithmes génériques coûtent `O(√n)` opérations de groupe.

- **Baby-Step Giant-Step** écrit `k = im+j` avec `m = ⌈√n⌉`, stocke les `jP` et cherche `Q-imP`. Coût `O(√n)` en temps et en mémoire.
- **Pollard rho** suit une marche pseudo-aléatoire `X_{i+1} = f(X_i)` avec des coefficients `(a_i,b_i)` tels que `X_i = a_iP+b_iQ`. Une collision donne une congruence linéaire en `k`. Le coût attendu est `O(√n)` avec `O(1)` mémoire ; en cas de collision inutile, on redémarre.

`crypto/ecdlp.py` construit des courbes jouets par énumération des points, factorise leur ordre et vérifie que les deux algorithmes retrouvent `k`. Pour secp256k1, `√n ≈ 2^128`, ce qui rend l'attaque directe infaisable.

## 5. ECDSA

Soit une clé privée `d ∈ [1,n-1]`, la clé publique `Q = dG`, et `z` l'entier représentant le hachage du message.

**Signature.** Choisir `k ∈ [1,n-1]`, calculer `R = kG`, `r = x(R) mod n`, puis

\[
s = k^{-1}(z+rd) \bmod n.
\]

On rejette `r = 0` ou `s = 0`. La variante low-s remplace éventuellement `s` par `n-s` lorsque `s > n/2`.

**Vérification.** Vérifier `1 ≤ r,s < n`, calculer `w = s^{-1}`, `u_1 = zw`, `u_2 = rw`, puis `P = u_1G+u_2Q`. La signature est valide si `P ≠ O` et `x(P) mod n = r`.

**Correction.** Comme `Q = dG` et `s = k^{-1}(z+rd)`,

\[
u_1G+u_2Q = s^{-1}(z+rd)G = kG = R,
\]

donc la coordonnée `x` redonne bien `r`. Toute modification du message ou de la clé change le point calculé.

La RFC 6979 remplace le nonce aléatoire par un nonce déterministe dérivé par HMAC-SHA256 de `d` et du message. La réutilisation de `k` reste catastrophique : deux signatures partageant `r` donnent

\[
k = \frac{z_1-z_2}{s_1-s_2} \bmod n,\qquad
d = \frac{s_1k-z_1}{r} \bmod n.
\]

Un biais sur les bits de `k` permet aussi une attaque par réseau (Hidden Number Problem), développée dans la partie sécurité.

## 6. EdDSA / Ed25519

La clé privée est une graine de 32 octets. On calcule `h = SHA-512(seed)`. La moitié gauche est écrêtée (*clamping*) pour obtenir le scalaire secret `a` ; la moitié droite sert de préfixe déterministe. La clé publique est `A = aB`.

Pour signer un message `M` :

1. `r = SHA-512(prefix ‖ M) mod l` ;
2. `R = rB` ;
3. `k = SHA-512(ENC(R) ‖ ENC(A) ‖ M) mod l` ;
4. `S = (r + ka) mod l`.

La signature est `ENC(R) ‖ ENC(S)`. Le nonce `r` dépend de la clé et du message : il n'y a aucun appel à un générateur aléatoire pendant la signature.

**Vérification.** On décode `A` et `R`, on exige `S < l`, puis on teste

\[
SB = R+kA.
\]

**Correction.**

\[
SB = (r+ka)B = rB + k(aB) = R+kA.
\]

La version avec cofacteur `8SB = 8R+8kA` neutralise les composantes de torsion. Le projet applique en plus les contrôles d'appartenance au sous-groupe premier et d'encodage canonique.

## 7. Malléabilité et rejeu

Pour ECDSA, si `(r,s)` est valide, alors `(r,n-s)` l'est aussi lorsque le vérificateur n'impose pas low-s. Les deux signatures ont le même signataire et le même message mais des octets différents, donc des hashes de transaction différents. Low-s supprime cette malléabilité en imposant `s ≤ n/2`.

EdDSA n'a pas cette transformation simple : la vérification exige `S < l` et l'équation porte sur `S` lui-même.

Le rejeu consiste à soumettre plusieurs fois une transaction déjà valide. Un nonce de compte strictement croissant, lié au signataire et vérifié lors de la validation de la chaîne, rejette la seconde soumission. Cette protection vaut pour une chaîne donnée ; entre deux réseaux indépendants, un identifiant de chaîne serait nécessaire.
