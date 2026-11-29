
import pytest

from modules.aes import (
    generate_key,
    encrypt_classic_mode,
    decrypt_classic_mode
)


@pytest.mark.parametrize(
    "mode",
    ["ECB", "CTR", "CFB", "OFB"]
)
@pytest.mark.parametrize(
    "key_size",
    [128, 192, 256]
)
def test_classic_mode_roundtrip(mode, key_size):

    key = generate_key(key_size, "Base64")
    message = "Hello CryptoLab! AES mode testing."

    encrypted = encrypt_classic_mode(
        message,
        key,
        mode
    )

    decrypted = decrypt_classic_mode(
        encrypted["ciphertext"],
        key,
        mode,
        encrypted["iv"]
    )

    assert decrypted == message


@pytest.mark.parametrize(
    "mode",
    ["CTR", "CFB", "OFB"]
)
def test_classic_modes_empty_message(mode):

    key = generate_key(256, "Base64")

    encrypted = encrypt_classic_mode(
        "",
        key,
        mode
    )

    decrypted = decrypt_classic_mode(
        encrypted["ciphertext"],
        key,
        mode,
        encrypted["iv"]
    )

    assert decrypted == ""


def test_ecb_does_not_use_iv():

    key = generate_key(256, "Base64")

    encrypted = encrypt_classic_mode(
        "CryptoLab",
        key,
        "ECB"
    )

    assert encrypted["iv"] is None


def test_ctr_requires_iv():

    key = generate_key(256, "Base64")

    with pytest.raises(ValueError):

        decrypt_classic_mode(
            "YWJj",
            key,
            "CTR"
        )
