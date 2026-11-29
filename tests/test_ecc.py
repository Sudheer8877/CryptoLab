
import pytest

from modules.ecc import (
    generate_ecc_keys,
    encrypt_ecc,
    decrypt_ecc
)


def test_ecc_key_generation():

    keys = generate_ecc_keys("P-256")

    assert "private_key" in keys
    assert "public_key" in keys
    assert keys["curve"] == "P-256"


@pytest.mark.parametrize(
    "curve",
    ["P-256", "P-384", "P-521"]
)
def test_ecc_encryption_decryption(curve):

    recipient = generate_ecc_keys(curve)

    message = "Hello CryptoLab ECC!"

    encrypted = encrypt_ecc(
        message,
        recipient["public_key"]
    )

    decrypted = decrypt_ecc(
        encrypted["ciphertext"],
        encrypted["ephemeral_public_key"],
        encrypted["salt"],
        encrypted["nonce"],
        recipient["private_key"]
    )

    assert decrypted == message


def test_ecc_with_aad():

    recipient = generate_ecc_keys()

    message = "Authenticated ECC message"
    aad = "CryptoLab authentication"

    encrypted = encrypt_ecc(
        message,
        recipient["public_key"],
        aad
    )

    decrypted = decrypt_ecc(
        encrypted["ciphertext"],
        encrypted["ephemeral_public_key"],
        encrypted["salt"],
        encrypted["nonce"],
        recipient["private_key"],
        aad
    )

    assert decrypted == message


def test_ecc_rejects_wrong_private_key():

    recipient1 = generate_ecc_keys()
    recipient2 = generate_ecc_keys()

    encrypted = encrypt_ecc(
        "Secret message",
        recipient1["public_key"]
    )

    with pytest.raises(ValueError):

        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient2["private_key"]
        )


def test_ecc_rejects_wrong_aad():

    recipient = generate_ecc_keys()

    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
        "Original AAD"
    )

    with pytest.raises(ValueError):

        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
            "Wrong AAD"
        )


def test_ecc_rejects_unsupported_curve():

    with pytest.raises(ValueError):
        generate_ecc_keys("P-192")


def test_ecc_rejects_empty_plaintext():

    recipient = generate_ecc_keys()

    with pytest.raises(ValueError):

        encrypt_ecc(
            "",
            recipient["public_key"]
        )
