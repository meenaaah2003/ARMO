from crypto.secp256k1 import G, is_on_curve

def test_G_sur_la_courbe():
    assert is_on_curve(G)

def test_point_infini():
    assert is_on_curve(None)

def test_faux_point():
    x, y = G
    assert not is_on_curve((x, y + 1))



from crypto.secp256k1 import point_add, p

def test_2G():
    R = point_add(G, G)
    assert is_on_curve(R)
    assert R[0] == 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5

def test_oppose():
    x, y = G
    assert point_add(G, (x, p - y)) is None

def test_zero():
    assert point_add(G, None) == G

from crypto.secp256k1 import scalar_mult, n

def test_mult_egale_addition():
    assert scalar_mult(3, G) == point_add(point_add(G, G), G)

def test_ordre():
    assert scalar_mult(n, G) is None      # n×G = O

def test_mult_5G():
    quatre_G = scalar_mult(4, G)
    assert scalar_mult(5, G) == point_add(quatre_G, G)

def test_mult_sur_la_courbe():
    assert is_on_curve(scalar_mult(12345, G))

def test_distributivite():
    # (7+11)G = 7G + 11G
    assert scalar_mult(18, G) == point_add(scalar_mult(7, G), scalar_mult(11, G))

def test_n_moins_1():
    # (n-1)G = -G : même x, y opposé
    x, y = G
    assert scalar_mult(n - 1, G) == (x, p - y)
    