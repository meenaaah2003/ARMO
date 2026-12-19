from crypto import get_scheme


def test_fake_scheme_contract():
    s = get_scheme("fake")
    sk, pk = s.keygen(b"seed")
    sig = s.sign(sk, b"msg")
    assert len(pk) == 32 and len(sig) == 64
    assert s.verify(pk, b"msg", sig)
    assert not s.verify(pk, b"autre", sig)
