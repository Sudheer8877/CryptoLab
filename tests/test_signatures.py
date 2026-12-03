
import pytest

from modules.signatures import (
    generate_signature_keys,
    sign_data,
    verify_signature,
    SUPPORTED_SIGNATURE_ALGORITHMS
)


@pytest.mark.parametrize(
    "algorithm",
    SUPPORTED_SIGNATURE_ALGORITHMS
)
def test_signature_key_generation(algorithm):
    keys = generate_signature_keys(algorithm)

    assert keys["algorithm"] == algorithm
    assert "PRIVATE KEY" in keys["private_key"]
    assert "PUBLIC KEY" in keys["public_key"]


@pytest.mark.parametrize(
    "algorithm",
    SUPPORTED_SIGNATURE_ALGORITHMS
)
@pytest.mark.parametrize(
    "signature_format",
    ["Base64", "Hex"]
)
def test_sign_and_verify(algorithm, signature_format):
    keys = generate_signature_keys(algorithm)

    message = b"CryptoLab Digital Signature Test"

    signature = sign_data(
        message,
        keys["private_key"],
        algorithm,
        signature_format
    )

    result = verify_signature(
        message,
        signature,
        keys["public_key"],
        algorithm,
        signature_format
    )

    assert result is True


@pytest.mark.parametrize(
    "algorithm",
    SUPPORTED_SIGNATURE_ALGORITHMS
)
def test_modified_message_fails_verification(algorithm):
    keys = generate_signature_keys(algorithm)

    signature = sign_data(
        b"Original message",
        keys["private_key"],
        algorithm
    )

    result = verify_signature(
        b"Modified message",
        signature,
        keys["public_key"],
        algorithm
    )

    assert result is False


def test_invalid_algorithm():
    with pytest.raises(ValueError):
        generate_signature_keys("INVALID")


def test_invalid_rsa_key_size():
    with pytest.raises(ValueError):
        generate_signature_keys("RSA-PSS", rsa_key_size=1024)


def test_invalid_ecc_curve():
    with pytest.raises(ValueError):
        generate_signature_keys("ECDSA", curve_name="INVALID")


def test_invalid_signature_format():
    keys = generate_signature_keys()

    with pytest.raises(ValueError):
        sign_data(
            b"Hello",
            keys["private_key"],
            signature_format="INVALID"
        )


def test_invalid_signature_encoding():
    keys = generate_signature_keys()

    with pytest.raises(ValueError):
        verify_signature(
            b"Hello",
            "not-valid-base64!",
            keys["public_key"]
        )


def test_empty_signature():
    keys = generate_signature_keys()

    with pytest.raises(ValueError):
        verify_signature(
            b"Hello",
            "",
            keys["public_key"]
        )


def test_invalid_private_key():
    with pytest.raises(ValueError):
        sign_data(b"Hello", "INVALID KEY")


def test_invalid_public_key():
    with pytest.raises(ValueError):
        verify_signature(
            b"Hello",
            "AAAA",
            "INVALID KEY"
        )


def test_wrong_private_key_type():
    keys = generate_signature_keys("ECDSA")

    with pytest.raises(ValueError):
        sign_data(
            b"Hello",
            keys["private_key"],
            algorithm="RSA-PSS"
        )


def test_wrong_public_key_type():
    keys = generate_signature_keys("ECDSA")

    with pytest.raises(ValueError):
        verify_signature(
            b"Hello",
            "AAAA",
            keys["public_key"],
            algorithm="RSA-PSS"
        )


def test_non_bytes_data_signing():
    keys = generate_signature_keys()

    with pytest.raises(TypeError):
        sign_data("Hello", keys["private_key"])


def test_non_bytes_data_verification():
    keys = generate_signature_keys()

    with pytest.raises(TypeError):
        verify_signature(
            "Hello",
            "AAAA",
            keys["public_key"]
        )

def test_algorithm_must_be_string():
    with pytest.raises(ValueError, match="Invalid digital signature algorithm"):
        generate_signature_keys(None)


def test_signature_format_must_be_string():
    keys = generate_signature_keys()

    with pytest.raises(ValueError, match="Invalid signature format"):
        sign_data(
            b"Hello",
            keys["private_key"],
            signature_format=None
        )


def test_missing_private_key():
    with pytest.raises(ValueError, match="Please provide a private key"):
        sign_data(b"Hello", "")


def test_missing_public_key():
    with pytest.raises(ValueError, match="Please provide a public key"):
        verify_signature(
            b"Hello",
            "AAAA",
            ""
        )