import pytest

from gui import sign_and_verify_demo


@pytest.mark.parametrize("scheme_name", ["ecdsa", "eddsa"])
def test_signature_demo_signs_and_verifies_without_returning_private_key(scheme_name):
    public_key, signature, valid = sign_and_verify_demo(
        scheme_name, "message de test"
    )

    assert public_key
    assert len(signature) == 64
    assert valid is True
