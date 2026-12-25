from crypto.modmath import inv_mod

def test_inv_mod_petit():
    assert inv_mod(3, 7) == 5

def test_inv_mod_propriete():
    p = 2**255 - 19
    a = 123456789
    assert (a * inv_mod(a, p)) % p == 1