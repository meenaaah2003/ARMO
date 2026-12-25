# Blockchain minimale

**Membre 4**

## Transactions

Une transaction contient le signataire (sa clé publique), le destinataire, le montant, le nonce de compte, l'horodatage, le type de schéma (`ecdsa` ou `eddsa`) et la signature.

Les champs signés sont sérialisés en JSON canonique : clés triées, séparateurs sans espaces, octets en hexadécimal. La signature porte sur cette représentation, qui inclut le type de schéma ; un changement de schéma invalide donc la signature. Les montants doivent être strictement positifs et les nonces positifs ou nuls. Le faux schéma de développement est refusé en production.

## Blocs, Merkle et preuve de travail

Un bloc contient son indice, le hash du bloc précédent, la liste des transactions, un horodatage et un nonce de minage. Le hash du bloc est SHA-256 d'un en-tête JSON canonique contenant notamment la racine de Merkle.

La racine de Merkle est calculée par paires de hashes SHA-256 ; une feuille impaire est dupliquée. Toute modification d'une transaction change son hash, la racine, le hash du bloc et donc le lien avec le bloc suivant.

La preuve de travail demande un hash de bloc commençant par `difficulty` zéros hexadécimaux. Le minage incrémente le nonce jusqu'à satisfaction ; `check` recalcule le hash.

## Validation complète

`validate_chain` rejoue toute la chaîne :

- indices croissants et hash du bloc précédent correct ;
- preuve de travail valide ;
- signatures des transactions valides ;
- nonce de compte attendu pour chaque signataire ;
- solde suffisant ;
- mise à jour des soldes et des nonces ;
- rejet des blocs ou transactions mal formés sans exception non contrôlée.

La racine de Merkle est engagée dans le hash du bloc : toute altération d'une transaction dans un bloc inclus invalide le lien suivant ou la preuve de travail. Le minage revalide aussi les transactions en attente, car un objet peut être modifié après son ajout au mempool.

## Nonce de compte et rejeu

Chaque compte possède un nonce attendu, initialement zéro. Une transaction n'est acceptée que si son nonce est exactement le prochain nonce du compte, puis le nonce est incrémenté après inclusion. Une transaction déjà incluse est donc rejetée si elle est soumise à nouveau. La protection est locale à une chaîne ; un identifiant de chaîne serait nécessaire pour bloquer le rejeu entre deux réseaux distincts.

## Tests

Les tests couvrent une chaîne mixte ECDSA/EdDSA, la validation d'une chaîne réelle, le rejet du faux schéma, le rejeu de nonce, le solde insuffisant, la modification d'une transaction stockée, un schéma incohérent, un bloc mal formé et la modification d'une transaction en attente avant minage.
