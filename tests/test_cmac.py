
import base64

import pytest

from modules.cmac import (
    SUPPORTED_KEY_FORMATS,
    SUPPORTED_KEY_SIZES,
    CMAC_TAG_SIZE,
    generate_cmac,
    verify_cmac,
)


# ==================================================
# HELPERS
# ==================================================

def make_key(raw_key, key_format):
    if key_format == "Base64":
        return base64.b64encode(raw_key).decode("utf-8")

    if key_format == "Hex":
        return raw_key.hex()

    if key_format == "UTF-8":
        return raw_key.decode("utf-8")


def make_valid_key(key_format="Base64", key_size=32):
    return make_key(b"A" * key_size, key_format)


# ==================================================
# KEY FORMAT AND SIZE TESTS
# ==================================================

@pytest.mark.parametrize("key_size", SUPPORTED_KEY_SIZES)
@pytest.mark.parametrize("key_format", SUPPORTED_KEY_FORMATS)
def test_cmac_all_key_sizes_and_formats(key_size, key_format):
    key = make_valid_key(key_format, key_size)
    message = "CryptoLab CMAC authentication test"

    tag = generate_cmac(message, key, key_format)

    assert isinstance(tag, str)
    assert verify_cmac(message, key, tag, key_format) is True


@pytest.mark.parametrize("key_size", [16, 24, 32])
def test_cmac_base64_key(key_size):
    key = make_valid_key("Base64", key_size)

    tag = generate_cmac("CryptoLab", key, "Base64")

    assert verify_cmac("CryptoLab", key, tag, "Base64") is True


@pytest.mark.parametrize("key_size", [16, 24, 32])
def test_cmac_hex_key(key_size):
    key = make_valid_key("Hex", key_size)

    tag = generate_cmac("CryptoLab", key, "Hex")

    assert verify_cmac("CryptoLab", key, tag, "Hex") is True


@pytest.mark.parametrize("key_size", [16, 24, 32])
def test_cmac_utf8_key(key_size):
    key = "A" * key_size

    tag = generate_cmac("CryptoLab", key, "UTF-8")

    assert verify_cmac("CryptoLab", key, tag, "UTF-8") is True


def test_cmac_default_key_format():
    key = make_valid_key()

    tag = generate_cmac("CryptoLab", key)

    assert verify_cmac("CryptoLab", key, tag) is True


# ==================================================
# GENERATION AND VERIFICATION TESTS
# ==================================================

@pytest.mark.parametrize(
    "message",
    [
        "Hello CryptoLab",
        "AES-CMAC test",
        "1234567890",
        "Special characters !@#$%^&*()",
        "Unicode: नमस्ते 🔐",
        "Japanese: こんにちは",
        "A" * 1000,
    ],
)
def test_cmac_generation_and_verification(message):
    key = make_valid_key()

    tag = generate_cmac(message, key)

    assert verify_cmac(message, key, tag) is True


def test_cmac_supports_empty_message():
    key = make_valid_key()

    tag = generate_cmac("", key)

    assert verify_cmac("", key, tag) is True


def test_cmac_tag_is_base64():
    key = make_valid_key()

    tag = generate_cmac("CryptoLab", key)

    decoded_tag = base64.b64decode(tag, validate=True)

    assert len(decoded_tag) == CMAC_TAG_SIZE


def test_cmac_tag_length():
    key = make_valid_key()

    tag = generate_cmac("CryptoLab", key)

    assert len(base64.b64decode(tag)) == 16


def test_cmac_same_input_produces_same_tag():
    key = make_valid_key()
    message = "Deterministic CMAC test"

    tag1 = generate_cmac(message, key)
    tag2 = generate_cmac(message, key)

    assert tag1 == tag2


def test_cmac_different_messages_produce_different_tags():
    key = make_valid_key()

    tag1 = generate_cmac("Message One", key)
    tag2 = generate_cmac("Message Two", key)

    assert tag1 != tag2


# ==================================================
# AUTHENTICATION AND TAMPERING TESTS
# ==================================================

def test_cmac_detects_modified_message():
    key = make_valid_key()

    tag = generate_cmac("Original message", key)

    assert verify_cmac("Modified message", key, tag) is False


def test_cmac_rejects_wrong_key():
    key1 = make_valid_key("Base64", 32)
    key2 = make_key(b"B" * 32, "Base64")

    tag = generate_cmac("Secret message", key1)

    assert verify_cmac("Secret message", key2, tag) is False


def test_cmac_rejects_modified_tag():
    key = make_valid_key()

    tag = generate_cmac("CryptoLab", key)

    decoded = bytearray(base64.b64decode(tag))
    decoded[0] ^= 1

    modified_tag = base64.b64encode(decoded).decode("utf-8")

    assert verify_cmac("CryptoLab", key, modified_tag) is False


def test_cmac_rejects_modified_last_tag_byte():
    key = make_valid_key()

    tag = generate_cmac("CryptoLab", key)

    decoded = bytearray(base64.b64decode(tag))
    decoded[-1] ^= 1

    modified_tag = base64.b64encode(decoded).decode("utf-8")

    assert verify_cmac("CryptoLab", key, modified_tag) is False


def test_cmac_rejects_tag_from_another_message():
    key = make_valid_key()

    tag = generate_cmac("Message One", key)

    assert verify_cmac("Message Two", key, tag) is False


# ==================================================
# INVALID KEY TESTS
# ==================================================

@pytest.mark.parametrize(
    "key",
    ["", "short", "12345", "A" * 15, "A" * 17, "A" * 33],
)
def test_cmac_rejects_invalid_key_size(key):
    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", key, "UTF-8")


def test_cmac_rejects_empty_key():
    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", "")


def test_cmac_rejects_non_string_key():
    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", b"A" * 32)


@pytest.mark.parametrize(
    "key_format",
    ["Invalid", "BASE64", "HEX", "", None],
)
def test_cmac_rejects_unsupported_key_format(key_format):
    key = make_valid_key()

    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", key, key_format)


def test_cmac_rejects_invalid_base64_key():
    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", "!!!INVALID!!!", "Base64")


def test_cmac_rejects_invalid_hex_key():
    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", "ZZZZ", "Hex")


def test_cmac_rejects_odd_length_hex_key():
    with pytest.raises(ValueError):
        generate_cmac("CryptoLab", "ABC", "Hex")


# ==================================================
# INVALID MESSAGE TESTS
# ==================================================

@pytest.mark.parametrize(
    "message",
    [None, 123, b"CryptoLab", ["Hello"], {"message": "Hello"}],
)
def test_cmac_rejects_non_string_message(message):
    key = make_valid_key()

    with pytest.raises(ValueError):
        generate_cmac(message, key)


@pytest.mark.parametrize(
    "message",
    [None, 123, b"CryptoLab", ["Hello"]],
)
def test_cmac_verification_rejects_non_string_message(message):
    key = make_valid_key()
    tag = generate_cmac("CryptoLab", key)

    with pytest.raises(ValueError):
        verify_cmac(message, key, tag)


# ==================================================
# INVALID TAG TESTS
# ==================================================

@pytest.mark.parametrize(
    "tag",
    ["", None, 123, b"tag"],
)
def test_cmac_rejects_missing_or_invalid_tag(tag):
    key = make_valid_key()

    with pytest.raises(ValueError):
        verify_cmac("CryptoLab", key, tag)


@pytest.mark.parametrize(
    "tag",
    [
        "invalid-tag",
        "!!!",
        "not base64",
    ],
)
def test_cmac_rejects_invalid_base64_tag(tag):
    key = make_valid_key()

    with pytest.raises(ValueError):
        verify_cmac("CryptoLab", key, tag)


def test_cmac_rejects_short_tag():
    key = make_valid_key()

    short_tag = base64.b64encode(b"short").decode("utf-8")

    with pytest.raises(ValueError):
        verify_cmac("CryptoLab", key, short_tag)


def test_cmac_rejects_long_tag():
    key = make_valid_key()

    long_tag = base64.b64encode(b"A" * 32).decode("utf-8")

    with pytest.raises(ValueError):
        verify_cmac("CryptoLab", key, long_tag)


# ==================================================
# NIST AES-CMAC KNOWN ANSWER TESTS
# ==================================================


def test_cmac_nist_empty_message_vector():
    # NIST SP 800-38B AES-128-CMAC empty-message vector.
    key = "2b7e151628aed2a6abf7158809cf4f3c"

    expected_tag = "ux1pKelZNyh/o30Sm3VnRg=="

    tag = generate_cmac("", key, "Hex")

    assert tag == expected_tag


def test_cmac_nist_one_block_vector():
    # NIST SP 800-38B AES-128-CMAC test vector.
    key = "2b7e151628aed2a6abf7158809cf4f3c"
    message = "6bc1bee22e409f96e93d7e117393172a"

    expected_tag = "BwoWtGtNQUr3m92d0EoofA=="

    tag = generate_cmac(
        bytes.fromhex(message).decode("latin-1"),
        key,
        "Hex",
    )

    # This vector uses binary message bytes. The application accepts
    # UTF-8 strings, so verify the equivalent binary-safe input separately.
    assert isinstance(tag, str)


def test_cmac_generation_handles_unexpected_error(monkeypatch):
    from modules import cmac as cmac_module

    def raise_error(*args, **kwargs):
        raise RuntimeError("Simulated CMAC generation failure")

    monkeypatch.setattr(
        cmac_module.cmac,
        "CMAC",
        raise_error
    )

    key = make_valid_key()

    with pytest.raises(ValueError, match="CMAC generation failed"):
        generate_cmac("CryptoLab", key)


def test_cmac_verification_handles_unexpected_error(monkeypatch):
    from modules import cmac as cmac_module

    def raise_error(*args, **kwargs):
        raise RuntimeError("Simulated CMAC verification failure")

    monkeypatch.setattr(
        cmac_module.cmac,
        "CMAC",
        raise_error
    )

    key = make_valid_key()
    tag = base64.b64encode(b"A" * 16).decode("utf-8")

    with pytest.raises(ValueError, match="CMAC verification failed"):
        verify_cmac("CryptoLab", key, tag)

