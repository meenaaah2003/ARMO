# Introduction et contexte

Une blockchain est un registre distribué dont l'intégrité repose sur deux primitives : les fonctions de hachage, qui chaînent les blocs et résument les transactions, et les signatures numériques, qui authentifient les transactions et empêchent leur répudiation.

Bitcoin et Ethereum utilisent ECDSA sur secp256k1. D'autres systèmes, comme Solana, Cardano ou Stellar, utilisent EdDSA sur Ed25519. Ce projet construit une blockchain minimale capable d'accepter les deux types de signatures dans le même réseau, afin de comparer leurs fondements, leurs performances et leur comportement face à certaines erreurs d'implémentation.

## Objectifs

- implémenter l'arithmétique modulaire et les lois de groupe de secp256k1 et Ed25519 ;
- implémenter ECDSA avec RFC 6979 et low-s, ainsi qu'EdDSA selon la RFC 8032 ;
- construire transactions, blocs, arbre de Merkle, preuve de travail et validation complète ;
- démontrer les attaques liées aux nonces, la malléabilité et le rejeu ;
- comparer le code maison à des bibliothèques de référence.

## Architecture

Le dépôt est organisé en couches :

- `crypto/` : arithmétique, courbes, ECDLP, ECDSA et EdDSA ;
- `chain/` : transaction, bloc, Merkle, preuve de travail et blockchain ;
- `attacks/` : réutilisation de nonce, biais de nonce, malléabilité, rejeu ;
- `bench/` : mesures et graphiques ;
- `tests/` : tests unitaires et vecteurs RFC ;
- `report/` : rapport et analyse.

Toutes les transactions réelles utilisent l'interface commune `keygen`, `sign`, `verify`. Le faux schéma de développement n'est plus accepté par la blockchain de production.
