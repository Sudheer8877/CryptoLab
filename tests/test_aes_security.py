
import base64
import pytest

from cryptography.exceptions import InvalidTag

from modules.aes import (
    generate_key,
    encrypt_data,
    decrypt_data,
    encrypt_cbc,
    decrypt_cbc,
    encrypt_classic_mode
)


def test_gcm_generates_unique_nonces():
    key = generate_key(256)
    message = "CryptoLab security test"

    result1 = encrypt_data(message, key)
    result2 = encrypt_data(message, key)

    assert result1["nonce"] != result2["nonce"]


def test_gcm_detects_modified_ciphertext():
    key = generate_key(256)

    result = encrypt_data("Secret message", key)

    ciphertext = bytearray(
        base64.b64decode(result["ciphertext"])
    )
    ciphertext[0] ^= 1

    modified = base64.b64encode(ciphertext).decode()

    with pytest.raises(InvalidTag):
        decrypt_data(
            modified,
            result["nonce"],
            key
        )


def test_gcm_rejects_wrong_key():
    key1 = generate_key(256)
    key2 = generate_key(256)

    result = encrypt_data("Secret message", key1)

    with pytest.raises(InvalidTag):
        decrypt_data(
            result["ciphertext"],
            result["nonce"],
            key2
        )


def test_gcm_rejects_wrong_aad():
    key = generate_key(256)

    result = encrypt_data(
        "Secret message",
        key,
        aad="Original AAD"
    )

    with pytest.raises(InvalidTag):
        decrypt_data(
            result["ciphertext"],
            result["nonce"],
            key,
            aad="Wrong AAD"
        )


def test_cbc_generates_fresh_parameters():
    key = generate_key(256)
    message = "CryptoLab CBC test"

    result1 = encrypt_cbc(message, key)
    result2 = encrypt_cbc(message, key)

    assert result1["salt"] != result2["salt"]
    assert result1["iv"] != result2["iv"]


def test_cbc_detects_modified_ciphertext():
    key = generate_key(256)

    result = encrypt_cbc("Secret message", key)

    ciphertext = bytearray(
        base64.b64decode(result["ciphertext"])
    )
    ciphertext[0] ^= 1

    modified = base64.b64encode(ciphertext).decode()

    with pytest.raises(ValueError, match="Authentication failed"):
        decrypt_cbc(
            modified,
            result["salt"],
            result["iv"],
            result["tag"],
            key
        )


def test_cbc_rejects_wrong_aad():
    key = generate_key(256)

    result = encrypt_cbc(
        "Secret message",
        key,
        aad="Original AAD"
    )

    with pytest.raises(ValueError, match="Authentication failed"):
        decrypt_cbc(
            result["ciphertext"],
            result["salt"],
            result["iv"],
            result["tag"],
            key,
            aad="Wrong AAD"
        )


@pytest.mark.parametrize("mode", ["CTR", "CFB", "OFB"])
def test_classic_modes_generate_fresh_ivs(mode):
    key = generate_key(256)

    result1 = encrypt_classic_mode("Hello", key, mode)
    result2 = encrypt_classic_mode("Hello", key, mode)

    assert result1["iv"] != result2["iv"]
