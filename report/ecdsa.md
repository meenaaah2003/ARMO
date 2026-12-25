# ECDSA sur secp256k1

**Membre 2**

## Choix d'implémentation

ECDSA est implémenté sur la courbe de Weierstrass paramétrable `WeierstrassCurve`. L'instance par défaut est secp256k1 ; l'instance `P256` sert aux vecteurs officiels de la RFC 6979. Les calculs de points utilisent la multiplication scalaire jacobienne de Member 1.

Les formats sont figés : clé privée de 32 octets, clé publique compressée de 33 octets (`02`/`03` suivi de `x`), signature brute de 64 octets `r ‖ s` en big-endian.

## Signature et vérification

Pour un message `msg`, on calcule `z = SHA-256(msg)` tronqué à 256 bits puis réduit modulo `n`. La signature avec nonce `k` est

\[
r = x(kG) \bmod n,\qquad s = k^{-1}(z+rd)\bmod n.
\]

La vérification calcule `u1 = zs^{-1}` et `u2 = rs^{-1}`, puis contrôle `x(u1G+u2Q) mod n = r`. Les entrées hors domaine et les signatures mal formées sont rejetées.

Le paramètre `low_s=True` remplace `s` par `n-s` lorsque `s > n/2`. La vérification par défaut refuse alors la forme haute. Le mode `low_s=False` est conservé uniquement pour les démonstrations de malléabilité et les attaques sur nonces biaisés.

## RFC 6979

Le nonce est produit par HMAC-SHA256 selon la RFC 6979 : `V` et `K` sont initialisés puis mis à jour avec `int2octets(d)` et `bits2octets(H(msg))`. La valeur candidate est rejetée si elle n'appartient pas à `[1,n-1]`. Le test `test_rfc6979_p256_sha256_sample` vérifie le vecteur officiel P-256/SHA-256 de l'annexe A.2.5 : nonce `k`, signature `(r,s)` et vérification. Des vecteurs secp256k1 et une comparaison avec `python-ecdsa` complètent la validation.

## Nonce imposé et mode vulnérable

`sign(d, msg, k=...)` accepte un nonce imposé. Ce mode est volontairement dangereux et ne doit servir qu'aux expériences : deux signatures avec le même `k` permettent de retrouver `d`. Le mode brut `low_s=False` est nécessaire à l'attaque HNP standard, car low-s masque le signe de `s`.

## Tests

Les tests couvrent la génération de clés, les signatures valides, les messages ou clés modifiés, les `k` invalides, low-s, la malléabilité, les conversions d'octets, le vecteur RFC 6979 P-256, les vecteurs secp256k1 et la comparaison avec la bibliothèque `python-ecdsa`.
