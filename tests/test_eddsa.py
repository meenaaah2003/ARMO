import pytest

from crypto.eddsa import EdDSAScheme


def test_rfc8032_vector_1():
    """RFC 8032 - Section 7.1 - Test Vector 1."""

    scheme = EdDSAScheme()

    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc4"
        "4449c5697b326919703bac031cae7f60"
    )

    expected_public_key = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a"
        "0ee172f3daa62325af021a68f707511a"
    )

    expected_signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a"
        "84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b"
    )

    message = b""

    private_key, public_key = scheme.keygen(seed)

    signature = scheme.sign(private_key, message)

    assert private_key == seed
    assert public_key == expected_public_key
    assert signature == expected_signature
    assert scheme.verify(public_key, message, signature)


def test_verify_rejects_wrong_message():
    scheme = EdDSAScheme()

    private_key, public_key = scheme.keygen(bytes(32))
    signature = scheme.sign(private_key, b"hello")

    assert not scheme.verify(public_key, b"wrong", signature)


def test_verify_rejects_modified_signature():
    scheme = EdDSAScheme()

    private_key, public_key = scheme.keygen(bytes(32))
    signature = scheme.sign(private_key, b"hello")

    modified_signature = bytes([signature[0] ^ 1]) + signature[1:]

    assert not scheme.verify(
        public_key, b"hello", modified_signature
    )


def test_verify_rejects_invalid_sizes():
    scheme = EdDSAScheme()

    assert not scheme.verify(b"short", b"hello", b"short")


def test_keygen_rejects_invalid_seed():
    scheme = EdDSAScheme()

    with pytest.raises(ValueError):
        scheme.keygen(b"short")


def test_reference_library():
    """Comparaison facultative avec PyNaCl."""
    nacl = pytest.importorskip("nacl.signing")

    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc4"
        "4449c5697b326919703bac031cae7f60"
    )

    scheme = EdDSAScheme()
    private_key, public_key = scheme.keygen(seed)

    reference = nacl.SigningKey(seed)

    assert public_key == bytes(reference.verify_key)
    assert scheme.sign(private_key, b"") == reference.sign(b"").signature