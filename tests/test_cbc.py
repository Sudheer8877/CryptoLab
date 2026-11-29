
import pytest

from modules.aes import (
    generate_key,
    encrypt_cbc,
    decrypt_cbc
)


@pytest.mark.parametrize("key_size", [128, 192, 256])
def test_cbc_encryption_decryption(key_size):
    key = generate_key(key_size, "Base64")

    encrypted = encrypt_cbc(
        "CryptoSuite AES CBC testing",
        key
    )

    decrypted = decrypt_cbc(
        encrypted["ciphertext"],
        encrypted["salt"],
        encrypted["iv"],
        encrypted["tag"],
        key
    )

    assert decrypted == "CryptoSuite AES CBC testing"


def test_cbc_with_aad():
    key = generate_key(256)

    encrypted = encrypt_cbc(
        "Automotive Cybersecurity",
        key,
        aad="CryptoSuite"
    )

    decrypted = decrypt_cbc(
        encrypted["ciphertext"],
        encrypted["salt"],
        encrypted["iv"],
        encrypted["tag"],
        key,
        aad="CryptoSuite"
    )

    assert decrypted == "Automotive Cybersecurity"


def test_cbc_wrong_key_fails():
    key = generate_key(256)
    wrong_key = generate_key(256)

    encrypted = encrypt_cbc("Secret message", key)

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            encrypted["salt"],
            encrypted["iv"],
            encrypted["tag"],
            wrong_key
        )


def test_cbc_tampered_ciphertext_fails():
    key = generate_key(256)
    encrypted = encrypt_cbc("Secret message", key)

    ciphertext = bytearray(
        __import__("base64").b64decode(encrypted["ciphertext"])
    )
    ciphertext[0] ^= 1

    import base64
    tampered_ciphertext = base64.b64encode(ciphertext).decode()

    with pytest.raises(ValueError):
        decrypt_cbc(
            tampered_ciphertext,
            encrypted["salt"],
            encrypted["iv"],
            encrypted["tag"],
            key
        )


def test_cbc_wrong_aad_fails():
    key = generate_key(256)

    encrypted = encrypt_cbc(
        "Secret message", key, aad="Correct AAD"
    )

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            encrypted["salt"],
            encrypted["iv"],
            encrypted["tag"],
            key,
            aad="Wrong AAD"
        )
