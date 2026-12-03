
import base64
from modules.aes import _decode_data

import pytest
from cryptography.exceptions import InvalidTag

from modules.aes import (
    SUPPORTED_CLASSIC_MODES,
    SUPPORTED_DATA_FORMATS,
    SUPPORTED_KEY_FORMATS,
    decrypt_cbc,
    decrypt_classic_mode,
    decrypt_data,
    encrypt_cbc,
    encrypt_classic_mode,
    encrypt_data,
    generate_key,
)


# --------------------------------------------------
# TEST HELPERS
# --------------------------------------------------

def modify_encoded_value(value, data_format):
    """Change one byte while keeping the selected encoding valid."""
    if data_format == "Hex":
        raw = bytes.fromhex(value)
        modified = bytes([raw[0] ^ 1]) + raw[1:]
        return modified.hex()

    raw = base64.b64decode(value)
    modified = bytes([raw[0] ^ 1]) + raw[1:]
    return base64.b64encode(modified).decode("utf-8")


# --------------------------------------------------
# KEY GENERATION TESTS
# --------------------------------------------------

@pytest.mark.parametrize("size", [128, 192, 256])
@pytest.mark.parametrize("key_format", SUPPORTED_KEY_FORMATS)
def test_key_generation(size, key_format):
    key = generate_key(size, key_format)

    assert isinstance(key, str)
    assert len(key) > 0

    if key_format == "Base64":
        raw_key = base64.b64decode(key, validate=True)
    elif key_format == "Hex":
        raw_key = bytes.fromhex(key)
    else:
        raw_key = key.encode("utf-8")

    assert len(raw_key) == size // 8


@pytest.mark.parametrize("size", [0, 64, 160, 512])
def test_invalid_key_size(size):
    with pytest.raises(ValueError):
        generate_key(size)


def test_invalid_key_format_generation():
    with pytest.raises(ValueError):
        generate_key(256, "Invalid")


# --------------------------------------------------
# AES-GCM TESTS
# --------------------------------------------------

@pytest.mark.parametrize("key_size", [128, 192, 256])
@pytest.mark.parametrize("key_format", SUPPORTED_KEY_FORMATS)
@pytest.mark.parametrize("data_format", SUPPORTED_DATA_FORMATS)
def test_gcm_encryption_decryption(
    key_size, key_format, data_format
):
    key = generate_key(key_size, key_format)
    original = "Hello CryptoLab! 🔐"

    encrypted = encrypt_data(
        original,
        key,
        key_format=key_format,
        data_format=data_format,
    )

    decrypted = decrypt_data(
        encrypted["ciphertext"],
        encrypted["nonce"],
        key,
        key_format=key_format,
        data_format=data_format,
    )

    assert decrypted == original


@pytest.mark.parametrize("data_format", SUPPORTED_DATA_FORMATS)
def test_gcm_encryption_with_aad(data_format):
    key = generate_key(256)
    original = "Authenticated message"
    aad = "CryptoLab additional data"

    encrypted = encrypt_data(
        original,
        key,
        aad=aad,
        data_format=data_format,
    )

    decrypted = decrypt_data(
        encrypted["ciphertext"],
        encrypted["nonce"],
        key,
        aad=aad,
        data_format=data_format,
    )

    assert decrypted == original


def test_gcm_empty_plaintext():
    key = generate_key(256)

    encrypted = encrypt_data("", key)

    decrypted = decrypt_data(
        encrypted["ciphertext"],
        encrypted["nonce"],
        key,
    )

    assert decrypted == ""


def test_gcm_wrong_key_fails():
    key1 = generate_key(256)
    key2 = generate_key(256)

    encrypted = encrypt_data("Secret message", key1)

    with pytest.raises(InvalidTag):
        decrypt_data(
            encrypted["ciphertext"],
            encrypted["nonce"],
            key2,
        )


def test_gcm_tampered_ciphertext_fails():
    key = generate_key(256)

    encrypted = encrypt_data("Secret message", key)

    tampered = modify_encoded_value(
        encrypted["ciphertext"], "Base64"
    )

    with pytest.raises(InvalidTag):
        decrypt_data(
            tampered,
            encrypted["nonce"],
            key,
        )


def test_gcm_tampered_nonce_fails():
    key = generate_key(256)

    encrypted = encrypt_data("Secret message", key)

    tampered_nonce = modify_encoded_value(
        encrypted["nonce"], "Base64"
    )

    with pytest.raises(InvalidTag):
        decrypt_data(
            encrypted["ciphertext"],
            tampered_nonce,
            key,
        )


def test_gcm_wrong_aad_fails():
    key = generate_key(256)

    encrypted = encrypt_data(
        "Secret message",
        key,
        aad="Correct AAD",
    )

    with pytest.raises(InvalidTag):
        decrypt_data(
            encrypted["ciphertext"],
            encrypted["nonce"],
            key,
            aad="Wrong AAD",
        )


def test_gcm_invalid_nonce_length():
    key = generate_key(256)

    encrypted = encrypt_data("Secret message", key)

    with pytest.raises(ValueError):
        decrypt_data(
            encrypted["ciphertext"],
            "AA==",
            key,
        )


def test_gcm_invalid_ciphertext_encoding():
    key = generate_key(256)

    with pytest.raises(ValueError):
        decrypt_data(
            "invalid-base64!",
            "AAAAAAAAAAAAAAAA",
            key,
        )


def test_gcm_invalid_data_format():
    key = generate_key(256)

    with pytest.raises(ValueError):
        encrypt_data(
            "Secret message",
            key,
            data_format="Invalid",
        )


# --------------------------------------------------
# AES-CBC TESTS
# --------------------------------------------------

@pytest.mark.parametrize("key_size", [128, 192, 256])
@pytest.mark.parametrize("key_format", SUPPORTED_KEY_FORMATS)
@pytest.mark.parametrize("data_format", SUPPORTED_DATA_FORMATS)
def test_cbc_encryption_decryption(
    key_size, key_format, data_format
):
    key = generate_key(key_size, key_format)
    original = "Hello CryptoLab CBC! 🔐"

    encrypted = encrypt_cbc(
        original,
        key,
        key_format=key_format,
        data_format=data_format,
    )

    decrypted = decrypt_cbc(
        encrypted["ciphertext"],
        encrypted["salt"],
        encrypted["iv"],
        encrypted["tag"],
        key,
        key_format=key_format,
        data_format=data_format,
    )

    assert decrypted == original


@pytest.mark.parametrize("data_format", SUPPORTED_DATA_FORMATS)
def test_cbc_encryption_with_aad(data_format):
    key = generate_key(256)
    original = "Authenticated CBC message"
    aad = "CryptoLab CBC AAD"

    encrypted = encrypt_cbc(
        original,
        key,
        aad=aad,
        data_format=data_format,
    )

    decrypted = decrypt_cbc(
        encrypted["ciphertext"],
        encrypted["salt"],
        encrypted["iv"],
        encrypted["tag"],
        key,
        aad=aad,
        data_format=data_format,
    )

    assert decrypted == original


def test_cbc_empty_plaintext():
    key = generate_key(256)

    encrypted = encrypt_cbc("", key)

    decrypted = decrypt_cbc(
        encrypted["ciphertext"],
        encrypted["salt"],
        encrypted["iv"],
        encrypted["tag"],
        key,
    )

    assert decrypted == ""


def test_cbc_wrong_key_fails():
    key1 = generate_key(256)
    key2 = generate_key(256)

    encrypted = encrypt_cbc("Secret message", key1)

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            encrypted["salt"],
            encrypted["iv"],
            encrypted["tag"],
            key2,
        )


@pytest.mark.parametrize(
    "field",
    ["ciphertext", "salt", "iv", "tag"],
)
@pytest.mark.parametrize("data_format", SUPPORTED_DATA_FORMATS)
def test_cbc_tampered_data_fails(field, data_format):
    key = generate_key(256)

    encrypted = encrypt_cbc(
        "Secret message",
        key,
        data_format=data_format,
    )

    encrypted[field] = modify_encoded_value(
        encrypted[field], data_format
    )

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            encrypted["salt"],
            encrypted["iv"],
            encrypted["tag"],
            key,
            data_format=data_format,
        )


def test_cbc_wrong_aad_fails():
    key = generate_key(256)

    encrypted = encrypt_cbc(
        "Secret message",
        key,
        aad="Correct AAD",
    )

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            encrypted["salt"],
            encrypted["iv"],
            encrypted["tag"],
            key,
            aad="Wrong AAD",
        )


def test_cbc_invalid_salt_length():
    key = generate_key(256)
    encrypted = encrypt_cbc("Secret message", key)

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            "AA==",
            encrypted["iv"],
            encrypted["tag"],
            key,
        )


def test_cbc_invalid_iv_length():
    key = generate_key(256)
    encrypted = encrypt_cbc("Secret message", key)

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            encrypted["salt"],
            "AA==",
            encrypted["tag"],
            key,
        )


def test_cbc_invalid_ciphertext_length():
    key = generate_key(256)
    encrypted = encrypt_cbc("Secret message", key)

    with pytest.raises(ValueError):
        decrypt_cbc(
            "AA==",
            encrypted["salt"],
            encrypted["iv"],
            encrypted["tag"],
            key,
        )


def test_cbc_invalid_tag_length():
    key = generate_key(256)
    encrypted = encrypt_cbc("Secret message", key)

    with pytest.raises(ValueError):
        decrypt_cbc(
            encrypted["ciphertext"],
            encrypted["salt"],
            encrypted["iv"],
            "AA==",
            key,
        )


# --------------------------------------------------
# AES CLASSIC MODE TESTS
# ECB, CTR, CFB and OFB
# --------------------------------------------------

@pytest.mark.parametrize("mode", SUPPORTED_CLASSIC_MODES)
@pytest.mark.parametrize("key_format", SUPPORTED_KEY_FORMATS)
@pytest.mark.parametrize("data_format", SUPPORTED_DATA_FORMATS)
def test_classic_mode_encryption_decryption(
    mode, key_format, data_format
):
    key = generate_key(256, key_format)
    original = "Hello CryptoLab classic AES! 🔐"

    encrypted = encrypt_classic_mode(
        original,
        key,
        mode=mode,
        key_format=key_format,
        data_format=data_format,
    )

    decrypted = decrypt_classic_mode(
        encrypted["ciphertext"],
        key,
        mode=mode,
        iv_b64=encrypted["iv"],
        key_format=key_format,
        data_format=data_format,
    )

    assert decrypted == original
    assert encrypted["mode"] == mode


@pytest.mark.parametrize("mode", SUPPORTED_CLASSIC_MODES)
def test_classic_modes_empty_plaintext(mode):
    key = generate_key(256)

    encrypted = encrypt_classic_mode(
        "",
        key,
        mode=mode,
    )

    decrypted = decrypt_classic_mode(
        encrypted["ciphertext"],
        key,
        mode=mode,
        iv_b64=encrypted["iv"],
    )

    assert decrypted == ""


def test_ecb_does_not_use_iv():
    key = generate_key(256)

    encrypted = encrypt_classic_mode(
        "ECB test",
        key,
        mode="ECB",
    )

    assert encrypted["iv"] is None


def test_ecb_rejects_iv():
    key = generate_key(256)
    encrypted = encrypt_classic_mode(
        "ECB test",
        key,
        mode="ECB",
    )

    with pytest.raises(ValueError):
        decrypt_classic_mode(
            encrypted["ciphertext"],
            key,
            mode="ECB",
            iv_b64="AAAAAAAAAAAAAAAAAAAAAA==",
        )


@pytest.mark.parametrize("mode", ["CTR", "CFB", "OFB"])
def test_classic_modes_require_iv(mode):
    key = generate_key(256)
    encrypted = encrypt_classic_mode(
        "Test message",
        key,
        mode=mode,
    )

    with pytest.raises(ValueError):
        decrypt_classic_mode(
            encrypted["ciphertext"],
            key,
            mode=mode,
        )


@pytest.mark.parametrize("mode", SUPPORTED_CLASSIC_MODES)
def test_classic_modes_reject_invalid_mode_name(mode):
    key = generate_key(256)

    with pytest.raises(ValueError):
        encrypt_classic_mode(
            "Test message",
            key,
            mode="INVALID",
        )


def test_classic_mode_invalid_iv_length():
    key = generate_key(256)
    encrypted = encrypt_classic_mode(
        "Test message",
        key,
        mode="CTR",
    )

    with pytest.raises(ValueError):
        decrypt_classic_mode(
            encrypted["ciphertext"],
            key,
            mode="CTR",
            iv_b64="AA==",
        )


def test_ecb_invalid_ciphertext_length():
    key = generate_key(256)

    with pytest.raises(ValueError):
        decrypt_classic_mode(
            base64.b64encode(b"short").decode("utf-8"),
            key,
            mode="ECB",
        )


# --------------------------------------------------
# INPUT VALIDATION TESTS
# --------------------------------------------------

@pytest.mark.parametrize("key", ["", None, "invalid"])
def test_invalid_key_input(key):
    with pytest.raises(ValueError):
        encrypt_data("Test message", key)


def test_invalid_key_length():
    invalid_key = base64.b64encode(b"short").decode("utf-8")

    with pytest.raises(ValueError):
        encrypt_data("Test message", invalid_key)


def test_invalid_key_encoding():
    with pytest.raises(ValueError):
        encrypt_data(
            "Test message",
            "invalid-base64!",
        )


def test_invalid_key_format():
    key = generate_key(256)

    with pytest.raises(ValueError):
        encrypt_data(
            "Test message",
            key,
            key_format="Invalid",
        )


def test_non_string_plaintext():
    key = generate_key(256)

    with pytest.raises(TypeError):
        encrypt_data(12345, key)


def test_non_string_aad():
    key = generate_key(256)

    with pytest.raises(TypeError):
        encrypt_data(
            "Test message",
            key,
            aad=12345,
        )

# ==================================================
# FINAL AES COVERAGE TESTS
# ==================================================

def test_decode_data_rejects_non_string():
    with pytest.raises(ValueError, match="Encoded data must be a string"):
        _decode_data(None)


def test_decode_data_rejects_unsupported_format():
    with pytest.raises(ValueError, match="Invalid data format or encoding"):
        _decode_data("CryptoLab", "UTF-8")


def test_encrypt_data_rejects_non_string_aad():
    key = generate_key()

    with pytest.raises(TypeError, match="AAD must be a string"):
        encrypt_data("Hello", key, aad=123)


def test_encrypt_cbc_rejects_non_string_plaintext():
    key = generate_key()

    with pytest.raises(TypeError, match="Plaintext must be a string"):
        encrypt_cbc(123, key)


def test_encrypt_cbc_rejects_non_string_aad():
    key = generate_key()

    with pytest.raises(TypeError, match="AAD must be a string"):
        encrypt_cbc("Hello", key, aad=123)


def test_decrypt_cbc_rejects_non_string_aad():
    with pytest.raises(TypeError, match="AAD must be a string"):
        decrypt_cbc(
            "ciphertext",
            "salt",
            "iv",
            "tag",
            "key",
            aad=123
        )


def test_encrypt_classic_mode_rejects_non_string_plaintext():
    key = generate_key()

    with pytest.raises(TypeError, match="Plaintext must be a string"):
        encrypt_classic_mode(123, key)


def test_decrypt_classic_mode_rejects_unsupported_mode():
    with pytest.raises(ValueError, match="Choose ECB, CTR, CFB or OFB"):
        decrypt_classic_mode(
            "ciphertext",
            "invalid-key",
            mode="INVALID"
        )

def test_encrypt_data_rejects_non_string_aad():
    key = generate_key()

    with pytest.raises(TypeError, match="AAD must be a string"):
        encrypt_data("Hello", key, aad=123)

def test_encrypt_data_rejects_non_string_aad():
    key = generate_key()

    with pytest.raises(TypeError, match="AAD must be a string"):
        encrypt_data("Hello", key, aad=123)

def test_decode_data_rejects_non_string():
    with pytest.raises(ValueError, match="Encoded data must be a string"):
        _decode_data(None)

def test_decode_data_rejects_unsupported_format():
    with pytest.raises(ValueError, match="Invalid data format or encoding"):
        _decode_data("CryptoLab", "UTF-8")

def test_encrypt_cbc_rejects_non_string_plaintext():
    key = generate_key()

    with pytest.raises(TypeError, match="Plaintext must be a string"):
        encrypt_cbc(123, key)

def test_encrypt_cbc_rejects_non_string_aad():
    key = generate_key()

    with pytest.raises(TypeError, match="AAD must be a string"):
        encrypt_cbc("Hello", key, aad=123)

def test_decrypt_cbc_rejects_non_string_aad():
    with pytest.raises(TypeError, match="AAD must be a string"):
        decrypt_cbc("ciphertext", "salt", "iv", "tag", "key", aad=123)

def test_encrypt_classic_mode_rejects_non_string_plaintext():
    key = generate_key()

    with pytest.raises(TypeError, match="Plaintext must be a string"):
        encrypt_classic_mode(123, key)

def test_decrypt_classic_mode_rejects_unsupported_mode():
    with pytest.raises(ValueError, match="Choose ECB, CTR, CFB or OFB"):
        decrypt_classic_mode("ciphertext", "invalid-key", mode="INVALID")

def test_decrypt_data_rejects_non_string_aad():
    with pytest.raises(TypeError, match="AAD must be a string"):
        decrypt_data("ciphertext", "nonce", "key", aad=123)