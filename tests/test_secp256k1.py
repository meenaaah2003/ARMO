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