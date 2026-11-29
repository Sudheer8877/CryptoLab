
import base64
import pytest

from modules.cmac import generate_cmac, verify_cmac


@pytest.mark.parametrize("key_size", [16, 24, 32])
def test_cmac_generation_and_verification(key_size):
    key = base64.b64encode(
        b"A" * key_size
    ).decode("utf-8")

    message = "Hello CryptoLab CMAC!"

    tag = generate_cmac(message, key)

    assert isinstance(tag, str)

    assert verify_cmac(message, key, tag) is True


def test_cmac_tag_length():
    key = base64.b64encode(
        b"A" * 32
    ).decode("utf-8")

    tag = generate_cmac("CryptoLab", key)

    decoded_tag = base64.b64decode(tag)

    assert len(decoded_tag) == 16


def test_cmac_detects_modified_message():
    key = base64.b64encode(
        b"B" * 32
    ).decode("utf-8")

    tag = generate_cmac("Original message", key)

    assert verify_cmac(
        "Modified message",
        key,
        tag
    ) is False


def test_cmac_rejects_wrong_key():
    key1 = base64.b64encode(
        b"C" * 32
    ).decode("utf-8")

    key2 = base64.b64encode(
        b"D" * 32
    ).decode("utf-8")

    tag = generate_cmac("Secret message", key1)

    assert verify_cmac(
        "Secret message",
        key2,
        tag
    ) is False


def test_cmac_rejects_modified_tag():
    key = base64.b64encode(
        b"E" * 32
    ).decode("utf-8")

    tag = generate_cmac("CryptoLab", key)

    decoded = bytearray(base64.b64decode(tag))
    decoded[0] ^= 1

    modified_tag = base64.b64encode(
        decoded
    ).decode("utf-8")

    assert verify_cmac(
        "CryptoLab",
        key,
        modified_tag
    ) is False


def test_cmac_supports_empty_message():
    key = base64.b64encode(
        b"F" * 32
    ).decode("utf-8")

    tag = generate_cmac("", key)

    assert verify_cmac("", key, tag) is True


def test_cmac_hex_key():
    key = "41" * 32

    tag = generate_cmac(
        "CryptoLab Hex Test",
        key,
        "Hex"
    )

    assert verify_cmac(
        "CryptoLab Hex Test",
        key,
        tag,
        "Hex"
    ) is True


def test_cmac_utf8_key():
    key = "A" * 32

    tag = generate_cmac(
        "CryptoLab UTF8 Test",
        key,
        "UTF-8"
    )

    assert verify_cmac(
        "CryptoLab UTF8 Test",
        key,
        tag,
        "UTF-8"
    ) is True


def test_cmac_rejects_invalid_key_size():
    key = base64.b64encode(
        b"short"
    ).decode("utf-8")

    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", key)


def test_cmac_rejects_invalid_tag():
    key = base64.b64encode(
        b"G" * 32
    ).decode("utf-8")

    with pytest.raises(ValueError):
        verify_cmac(
            "CryptoLab",
            key,
            "invalid-tag"
        )
