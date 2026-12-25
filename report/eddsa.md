# EdDSA / Ed25519

**Membre 3**

## Principe

Ed25519 est l'instance d'EdDSA sur la courbe d'Edwards tordue `-x²+y² = 1+d x²y²` modulo `p = 2^255-19`, d'ordre `8l`. La clé privée est une graine de 32 octets. SHA-512 de la graine donne un scalaire secret écrêté et un préfixe utilisé pour dériver le nonce.

## Clés et signature

Le scalaire secret `a` est obtenu par *clamping* : les trois bits bas sont annulés, le bit 254 est forcé et le bit 255 effacé. La clé publique est `A = aB`, encodée en 32 octets little-endian avec le bit de parité de `x` dans le bit de poids fort.

Pour signer `M` :

1. `r = SHA-512(prefix ‖ M) mod l` ;
2. `R = rB` ;
3. `k = SHA-512(ENC(R) ‖ ENC(A) ‖ M) mod l` ;
4. `S = (r+ka) mod l`.

La signature est `ENC(R) ‖ ENC(S)`. Le nonce est déterministe et dépend de la clé et du message ; aucun générateur aléatoire n'intervient pendant la signature.

## Vérification robuste

Le vérificateur :

- exige les longueurs 32 et 64 octets ;
- décode `A` et `R` et vérifie leur encodage canonique ;
- exige `S < l` ;
- rejette les points hors du sous-groupe premier et les clés de petit ordre ;
- contrôle `SB = R+kA`.

Ces contrôles sont plus stricts que la seule équation RFC 8032 et éliminent les composantes de torsion. Les clés et signatures générées par le code restent compatibles avec PyNaCl.

## Validation

Les cinq vecteurs de la section 7.1 de la RFC 8032 sont testés : messages de 0, 1, 2 et 1023 octets, ainsi que le vecteur SHA(abc). Une comparaison avec PyNaCl vérifie en plus les clés publiques et les signatures sur des entrées aléatoires.

## Résistance aux erreurs de nonce

Ed25519 ne tire pas de nonce aléatoire à la signature : une panne de RNG ne provoque donc pas la réutilisation d'un nonce entre deux messages. Un biais ou une panne pendant le hachage ou le calcul du point peut néanmoins produire une signature incorrecte ou, dans certains modèles de faute, une fuite. L'implémentation Python n'est pas à temps constant et ne prétend pas résister seule aux canaux auxiliaires.
