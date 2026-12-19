"""Couche cryptographique : arithmétique modulaire, courbes, ECDLP, signatures."""


def get_scheme(name: str):
    """Retourne une instance du schéma de signature demandé : "fake", "ecdsa" ou "eddsa"."""
    if name == "fake":
        from .fake_scheme import FakeScheme
        return FakeScheme()
    if name == "ecdsa":
        from .ecdsa_adapter import ECDSAScheme      # membre 2
        return ECDSAScheme()
    if name == "eddsa":
        from .eddsa import EdDSAScheme      # membre 3
        return EdDSAScheme()
    raise ValueError(f"schéma inconnu : {name}")
