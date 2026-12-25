# Conclusion

Le projet met en place une chaîne complète : arithmétique sur corps fini, courbes secp256k1 et Ed25519, ECDSA avec RFC 6979 et low-s, EdDSA conforme à la RFC 8032, puis blockchain minimale avec transactions signées, Merkle, preuve de travail, soldes et nonces de compte.

Les signatures ECDSA et EdDSA cohabitent dans une même chaîne et sont validées par une interface commune. Les attaques montrent les conséquences pratiques d'une mauvaise gestion des nonces : réutilisation et biais permettent de retrouver la clé privée. La malléabilité ECDSA est neutralisée par low-s, et le rejeu est rejeté par le nonce de compte. EdDSA évite la dépendance à un aléa de signature, sans pour autant supprimer les risques de faute ou de canal auxiliaire.

Les mesures confirment que le code pédagogique est plus lent que les bibliothèques optimisées, tout en restant suffisant pour des blocs de taille réduite. Les perspectives sont l'ajout d'un identifiant de chaîne, une bibliothèque cryptographique à temps constant pour une version de production, et une étude plus systématique des paramètres de l'attaque HNP.
