def inv_mod(a, m):
    """Inverse modulaire : renvoie x tel que (a * x) % m == 1."""
    a = a % m
    if a == 0:
        raise ZeroDivisionError("0 n'a pas d'inverse modulaire")
    return pow(a, -1, m)