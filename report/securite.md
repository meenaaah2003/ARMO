# Analyse de sécurité

**Membre 5**

## 1. Réutilisation de nonce ECDSA

Deux signatures ECDSA `(r,s1)` et `(r,s2)` sur les hachages `z1,z2` partagent le même nonce `k` si elles ont le même `r`. Les équations

\[
s_1k = z_1+r d,\qquad s_2k = z_2+r d \pmod n
\]

donnent

\[
k = \frac{z_1-z_2}{s_1-s_2}\bmod n,\qquad
d = \frac{s_1k-z_1}{r}\bmod n.
\]

Le module `attacks/nonce_reuse.py` applique cette formule et gère les signatures low-s. En effet, low-s a pu remplacer chaque `s_i` par `n-s_i`. L'attaque essaie donc les quatre combinaisons de signes et valide le candidat `d` sur les deux signatures et, si elle est fournie, contre la clé publique `Q = dG`. Les tests retrouvent la clé à partir de signatures brutes et de signatures low-s par défaut. Low-s ne protège donc pas contre la réutilisation d'un nonce.

## 2. Biais de nonce et Hidden Number Problem

On suppose que chaque nonce est petit : `k_i < B = 2^(qlen-b)`, c'est-à-dire que `b` bits de poids fort sont connus nuls. De

\[
s_i k_i = z_i+r_i d \pmod n
\]

on déduit, avec `a_i = r_i s_i^{-1} mod n` et `b_i = z_i s_i^{-1} mod n`,

\[
a_i d+b_i \equiv k_i \pmod n,\qquad |k_i|<B.
\]

C'est une instance du Hidden Number Problem. Le module `attacks/nonce_bias.py` construit un réseau par plongement de Kannan. Avec `m` signatures, la base contient les lignes `n²e_i`, puis les lignes formées par les `n a_i` et les `n b_i`, avec des coordonnées `B` et `nB` pour équilibrer les termes. Une combinaison linéaire des lignes fait apparaître `(n k_i, B d, nB)` ; LLL cherche ce vecteur court. Les candidats `d` sont extraits des coordonnées finales puis vérifiés en recalculant les nonces et `dG`.

L'implémentation utilise LLL exact de SymPy. Les tests utilisent 12 signatures avec 32 bits de poids fort nuls et retrouvent la clé ; des essais avec 20 signatures et 16 bits nuls fonctionnent également. L'attaque est volontairement lancée sur des signatures brutes (`low_s=False`) : low-s masque le signe de `s` et n'est pas une protection contre un nonce biaisé.

**Limites.** Le nombre de signatures doit être suffisant pour que l'information `m×b` dépasse la taille de `n`, et la réduction LLL devient plus coûteuse quand la dimension augmente. Le projet choisit donc une attaque pédagogique avec un biais fort et un petit réseau, représentatif du risque réel mais pas d'une attaque optimisée à grande échelle.

## 3. Malléabilité

Sans contrainte low-s, `(r,s)` et `(r,n-s)` sont toutes deux valides. L'expérience `attacks/malleability.py` vérifie ce fait avec `verify(..., low_s=False)` puis montre que la vérification par défaut rejette la forme haute. La signature jumelle change les octets de la signature et donc le hash de la transaction, même si elle porte sur le même message. La contre-mesure low-s impose `s ≤ n/2` et élimine cette transformation.

## 4. Rejeu de transaction

Une transaction valide déjà incluse peut être soumise à nouveau. La blockchain applique un nonce de compte strictement croissant : le nonce attendu après inclusion vaut `1` et la transaction rejouée porte encore `0`. `attempt_replay` vérifie que la seconde soumission est rejetée avec « Nonce incorrect » et que solde et nonce restent inchangés.

La protection est limitée à une même chaîne. Deux réseaux partageant les mêmes comptes et états pourraient accepter la même transaction ; un identifiant de chaîne inclus dans les octets signés serait alors nécessaire.

## 5. Résistance d'EdDSA

Ed25519 dérive son nonce de `SHA-512(prefix ‖ message)` : une panne ou une réutilisation du générateur aléatoire pendant la signature ne produit pas un nonce répété. Les tests vérifient la signature déterministe et l'usage des vecteurs RFC. Cette résistance ne couvre pas les fautes d'implémentation, les erreurs de hachage ou les canaux auxiliaires. L'arithmétique Python n'est pas à temps constant ; une implémentation de production devrait utiliser des primitives constant-time et une bibliothèque auditée.
