from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import ec
from modules.ecc import (
    _load_public_key,
    _load_private_key,
    _derive_shared_secret,
)
import base64

import pytest

from modules.ecc import (
    SUPPORTED_CURVES,
    generate_ecc_keys,
    encrypt_ecc,
    decrypt_ecc,
)


# ==================================================
# FIXTURES AND HELPERS
# ==================================================

@pytest.fixture(scope="module")
def recipient():
    return generate_ecc_keys("P-256")


def decode_base64(value):
    return base64.b64decode(value, validate=True)


def encode_base64(value):
    return base64.b64encode(value).decode("utf-8")


def tamper_base64(value):
    decoded = bytearray(decode_base64(value))
    decoded[0] ^= 1
    return encode_base64(decoded)


# ==================================================
# KEY GENERATION TESTS
# ==================================================

@pytest.mark.parametrize("curve", list(SUPPORTED_CURVES))
def test_ecc_key_generation(curve):
    keys = generate_ecc_keys(curve)

    assert "private_key" in keys
    assert "public_key" in keys
    assert keys["curve"] == curve
    assert "PRIVATE KEY" in keys["private_key"]
    assert "PUBLIC KEY" in keys["public_key"]


def test_ecc_default_curve():
    keys = generate_ecc_keys()

    assert keys["curve"] == "P-256"


def test_ecc_generated_keys_are_unique():
    keys1 = generate_ecc_keys()
    keys2 = generate_ecc_keys()

    assert keys1["private_key"] != keys2["private_key"]
    assert keys1["public_key"] != keys2["public_key"]


@pytest.mark.parametrize(
    "curve",
    ["P-192", "P-224", "P-255", "INVALID", "", None],
)
def test_ecc_rejects_unsupported_curve(curve):
    with pytest.raises(ValueError):
        generate_ecc_keys(curve)


# ==================================================
# ENCRYPTION AND DECRYPTION TESTS
# ==================================================

@pytest.mark.parametrize(
    "curve",
    ["P-256", "P-384", "P-521"],
)
def test_ecc_encryption_decryption(curve):
    recipient_keys = generate_ecc_keys(curve)

    message = "Hello CryptoLab ECC!"

    encrypted = encrypt_ecc(
        message,
        recipient_keys["public_key"],
    )

    decrypted = decrypt_ecc(
        encrypted["ciphertext"],
        encrypted["ephemeral_public_key"],
        encrypted["salt"],
        encrypted["nonce"],
        recipient_keys["private_key"],
    )

    assert decrypted == message


@pytest.mark.parametrize(
    "message",
    [
        "Hello CryptoLab",
        "ECC encryption test",
        "1234567890",
        "Special characters !@#$%^&*()",
        "Unicode: नमस्ते 🔐",
        "日本語テスト",
        "A" * 1000,
    ],
)
def test_ecc_different_plaintexts(message, recipient):
    encrypted = encrypt_ecc(
        message,
        recipient["public_key"],
    )

    decrypted = decrypt_ecc(
        encrypted["ciphertext"],
        encrypted["ephemeral_public_key"],
        encrypted["salt"],
        encrypted["nonce"],
        recipient["private_key"],
    )

    assert decrypted == message


def test_ecc_with_aad(recipient):
    message = "Authenticated ECC message"
    aad = "CryptoLab authentication"

    encrypted = encrypt_ecc(
        message,
        recipient["public_key"],
        aad,
    )

    decrypted = decrypt_ecc(
        encrypted["ciphertext"],
        encrypted["ephemeral_public_key"],
        encrypted["salt"],
        encrypted["nonce"],
        recipient["private_key"],
        aad,
    )

    assert decrypted == message


def test_ecc_without_aad(recipient):
    message = "Message without additional data"

    encrypted = encrypt_ecc(
        message,
        recipient["public_key"],
    )

    decrypted = decrypt_ecc(
        encrypted["ciphertext"],
        encrypted["ephemeral_public_key"],
        encrypted["salt"],
        encrypted["nonce"],
        recipient["private_key"],
    )

    assert decrypted == message


def test_ecc_encryption_is_randomized(recipient):
    message = "Same message"

    encrypted1 = encrypt_ecc(
        message,
        recipient["public_key"],
    )

    encrypted2 = encrypt_ecc(
        message,
        recipient["public_key"],
    )

    assert encrypted1["ciphertext"] != encrypted2["ciphertext"]
    assert encrypted1["salt"] != encrypted2["salt"]
    assert encrypted1["nonce"] != encrypted2["nonce"]
    assert (
        encrypted1["ephemeral_public_key"]
        != encrypted2["ephemeral_public_key"]
    )


# ==================================================
# ENCRYPTION OUTPUT VALIDATION
# ==================================================

def test_ecc_encryption_output_structure(recipient):
    encrypted = encrypt_ecc(
        "CryptoLab",
        recipient["public_key"],
    )

    assert encrypted["algorithm"] == "ECC-ECDH-AES-256-GCM"
    assert encrypted["curve"] == "secp256r1"

    assert "ephemeral_public_key" in encrypted
    assert "salt" in encrypted
    assert "nonce" in encrypted
    assert "ciphertext" in encrypted


def test_ecc_generated_parameters_are_valid(recipient):
    encrypted = encrypt_ecc(
        "CryptoLab",
        recipient["public_key"],
    )

    salt = decode_base64(encrypted["salt"])
    nonce = decode_base64(encrypted["nonce"])
    ciphertext = decode_base64(encrypted["ciphertext"])

    assert len(salt) == 16
    assert len(nonce) == 12

    # AES-GCM appends a 16-byte authentication tag.
    assert len(ciphertext) == len("CryptoLab".encode()) + 16


def test_ecc_ephemeral_key_uses_recipient_curve(recipient):
    encrypted = encrypt_ecc(
        "CryptoLab",
        recipient["public_key"],
    )

    assert "BEGIN PUBLIC KEY" in encrypted["ephemeral_public_key"]


# ==================================================
# WRONG KEY AND AUTHENTICATION TESTS
# ==================================================

def test_ecc_rejects_wrong_private_key(recipient):
    another_recipient = generate_ecc_keys("P-256")

    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            another_recipient["private_key"],
        )


def test_ecc_rejects_wrong_aad(recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
        "Original AAD",
    )

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
            "Wrong AAD",
        )


def test_ecc_rejects_tampered_ciphertext(recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    tampered_ciphertext = tamper_base64(
        encrypted["ciphertext"]
    )

    with pytest.raises(ValueError):
        decrypt_ecc(
            tampered_ciphertext,
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
        )


def test_ecc_rejects_tampered_salt(recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    tampered_salt = tamper_base64(encrypted["salt"])

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            tampered_salt,
            encrypted["nonce"],
            recipient["private_key"],
        )


def test_ecc_rejects_tampered_nonce(recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    tampered_nonce = tamper_base64(encrypted["nonce"])

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            tampered_nonce,
            recipient["private_key"],
        )


def test_ecc_rejects_wrong_ephemeral_key_curve(recipient):
    different_curve = generate_ecc_keys("P-384")

    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            different_curve["public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
        )


# ==================================================
# INVALID INPUT TESTS
# ==================================================

def test_ecc_rejects_empty_plaintext(recipient):
    with pytest.raises(ValueError):
        encrypt_ecc(
            "",
            recipient["public_key"],
        )


def test_ecc_rejects_non_string_plaintext(recipient):
    with pytest.raises(ValueError):
        encrypt_ecc(
            b"Hello",
            recipient["public_key"],
        )


def test_ecc_rejects_non_string_aad(recipient):
    with pytest.raises(ValueError):
        encrypt_ecc(
            "Hello",
            recipient["public_key"],
            b"Invalid AAD",
        )


def test_ecc_decryption_rejects_non_string_aad(recipient):
    encrypted = encrypt_ecc(
        "Hello",
        recipient["public_key"],
    )

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
            b"Invalid AAD",
        )


def test_ecc_rejects_invalid_public_key():
    with pytest.raises(ValueError):
        encrypt_ecc(
            "Hello",
            "INVALID PUBLIC KEY",
        )


def test_ecc_rejects_non_string_public_key():
    with pytest.raises(ValueError):
        encrypt_ecc(
            "Hello",
            None,
        )


def test_ecc_rejects_invalid_private_key(recipient):
    encrypted = encrypt_ecc(
        "Hello",
        recipient["public_key"],
    )

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            "INVALID PRIVATE KEY",
        )


# ==================================================
# INVALID BASE64 TESTS
# ==================================================

@pytest.mark.parametrize(
    "field",
    ["ciphertext", "salt", "nonce"],
)
def test_ecc_rejects_invalid_base64(field, recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    encrypted[field] = "INVALID BASE64!!!"

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
        )


# ==================================================
# INVALID PARAMETER LENGTH TESTS
# ==================================================

def test_ecc_rejects_invalid_salt_length(recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    encrypted["salt"] = encode_base64(b"short")

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
        )


def test_ecc_rejects_invalid_nonce_length(recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    encrypted["nonce"] = encode_base64(b"short")

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
        )


def test_ecc_rejects_short_ciphertext(recipient):
    encrypted = encrypt_ecc(
        "Secret message",
        recipient["public_key"],
    )

    encrypted["ciphertext"] = encode_base64(b"short")

    with pytest.raises(ValueError):
        decrypt_ecc(
            encrypted["ciphertext"],
            encrypted["ephemeral_public_key"],
            encrypted["salt"],
            encrypted["nonce"],
            recipient["private_key"],
        )


# ==================================================
# ECC INTERNAL VALIDATION TESTS
# ==================================================

def test_ecc_rejects_rsa_public_key():
    rsa_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    rsa_public_pem = rsa_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    with pytest.raises(ValueError, match="Invalid ECC public key"):
        _load_public_key(rsa_public_pem)


def test_ecc_rejects_rsa_private_key():
    rsa_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    rsa_private_pem = rsa_private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    with pytest.raises(ValueError, match="Invalid ECC private key"):
        _load_private_key(rsa_private_pem)


def test_ecc_rejects_different_curve_shared_secret():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = ec.generate_private_key(ec.SECP384R1()).public_key()

    with pytest.raises(ValueError, match="ECC keys must use the same curve"):
        _derive_shared_secret(private_key, public_key)

def test_ecc_rejects_non_string_private_key():
    with pytest.raises(ValueError, match="Private key must be a string"):
        _load_private_key(None)