"""Preuve de travail pedagogique : hash commencant par N zeros hexadecimaux."""


def mine(block, difficulty: int):
    if not isinstance(difficulty, int) or difficulty < 0:
        raise ValueError("difficulty doit etre un entier positif ou nul")
    target = "0" * difficulty
    block.nonce = 0
    while not block.hash().hex().startswith(target):
        block.nonce += 1
    return block


def check(block, difficulty: int) -> bool:
    if not isinstance(difficulty, int) or difficulty < 0:
        return False
    try:
        return block.hash().hex().startswith("0" * difficulty)
    except (AttributeError, TypeError, ValueError):
        return False
