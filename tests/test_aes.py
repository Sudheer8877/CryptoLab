
import pytest

from modules.aes import (
    generate_key,
    encrypt_data,
    decrypt_data
)


@pytest.mark.parametrize("size", [128, 192, 256])
def test_key_generation(size):

    key = generate_key(size)

    assert isinstance(key, str)
    assert len(key) > 0


def test_aes_encryption_decryption():

    key = generate_key(256)

    original = "Hello CryptoSuite!"

    encrypted = encrypt_data(original, key)

    decrypted = decrypt_data(
        encrypted["ciphertext"],
        encrypted["nonce"],
        key
    )

    assert decrypted == original


def test_wrong_key_fails():

    key1 = generate_key(256)
    key2 = generate_key(256)

    encrypted = encrypt_data("Secret message", key1)

    with pytest.raises(Exception):
        decrypt_data(
            encrypted["ciphertext"],
            encrypted["nonce"],
            key2
        )


def test_tampered_ciphertext_fails():

    key = generate_key(256)

    encrypted = encrypt_data("Secret message", key)

    ciphertext = encrypted["ciphertext"]

    tampered = (
        ("A" if ciphertext[0] != "A" else "B")
        + ciphertext[1:]
    )

    with pytest.raises(Exception):
        decrypt_data(
            tampered,
            encrypted["nonce"],
            key
        )
