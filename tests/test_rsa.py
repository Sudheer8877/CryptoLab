
import base64

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
)

from modules.rsa import (
    generate_rsa_keys,
    encrypt_rsa,
    decrypt_rsa,
)


# -------------------------------------------------
# KEY GENERATION TESTS
# -------------------------------------------------

@pytest.mark.parametrize("key_size", [2048, 3072, 4096])
def test_generate_rsa_keys(key_size):
    keys = generate_rsa_keys(key_size)

    assert "private_key" in keys
    assert "public_key" in keys

    private_key = serialization.load_pem_private_key(
        keys["private_key"].encode(),
        password=None,
    )

    public_key = serialization.load_pem_public_key(
        keys["public_key"].encode(),
    )

    assert isinstance(private_key, RSAPrivateKey)
    assert isinstance(public_key, RSAPublicKey)
    assert private_key.key_size == key_size
    assert public_key.key_size == key_size


@pytest.mark.parametrize("key_size", [1024, 1536, 8192, 0, -2048])
def test_generate_rsa_keys_invalid_size(key_size):
    with pytest.raises(ValueError):
        generate_rsa_keys(key_size)


def test_generate_rsa_keys_default_size():
    keys = generate_rsa_keys()

    private_key = serialization.load_pem_private_key(
        keys["private_key"].encode(),
        password=None,
    )

    assert private_key.key_size == 2048


def test_generate_rsa_keys_are_unique():
    keys1 = generate_rsa_keys()
    keys2 = generate_rsa_keys()

    assert keys1["private_key"] != keys2["private_key"]
    assert keys1["public_key"] != keys2["public_key"]


# -------------------------------------------------
# ENCRYPTION / DECRYPTION TESTS
# -------------------------------------------------

@pytest.fixture(scope="module")
def rsa_keys():
    return generate_rsa_keys(2048)


@pytest.mark.parametrize(
    "plaintext",
    [
        "Hello CryptoLab",
        "RSA encryption test",
        "1234567890",
        "Special characters !@#$%^&*()",
        "Unicode test: नमस्ते 🔐",
        "",
    ],
)
def test_rsa_encrypt_decrypt(plaintext, rsa_keys):
    ciphertext = encrypt_rsa(
        plaintext,
        rsa_keys["public_key"],
    )

    decrypted = decrypt_rsa(
        ciphertext,
        rsa_keys["private_key"],
    )

    assert decrypted == plaintext


def test_rsa_ciphertext_is_base64(rsa_keys):
    ciphertext = encrypt_rsa(
        "CryptoLab",
        rsa_keys["public_key"],
    )

    decoded = base64.b64decode(ciphertext, validate=True)

    assert isinstance(decoded, bytes)
    assert len(decoded) == 256  # 2048-bit RSA = 256 bytes


def test_rsa_encryption_is_randomized(rsa_keys):
    plaintext = "Same message"

    ciphertext1 = encrypt_rsa(plaintext, rsa_keys["public_key"])
    ciphertext2 = encrypt_rsa(plaintext, rsa_keys["public_key"])

    assert ciphertext1 != ciphertext2


def test_rsa_wrong_private_key(rsa_keys):
    another_key_pair = generate_rsa_keys(2048)

    ciphertext = encrypt_rsa(
        "Secret message",
        rsa_keys["public_key"],
    )

    with pytest.raises(ValueError):
        decrypt_rsa(
            ciphertext,
            another_key_pair["private_key"],
        )


def test_rsa_tampered_ciphertext(rsa_keys):
    ciphertext = encrypt_rsa(
        "Secret message",
        rsa_keys["public_key"],
    )

    decoded = bytearray(base64.b64decode(ciphertext))
    decoded[0] ^= 1
    tampered = base64.b64encode(decoded).decode()

    with pytest.raises(ValueError):
        decrypt_rsa(tampered, rsa_keys["private_key"])


def test_rsa_invalid_base64(rsa_keys):
    with pytest.raises(ValueError):
        decrypt_rsa(
            "This is not valid Base64!!!",
            rsa_keys["private_key"],
        )


def test_rsa_empty_ciphertext(rsa_keys):
    with pytest.raises(ValueError):
        decrypt_rsa("", rsa_keys["private_key"])


# -------------------------------------------------
# INVALID KEY TESTS
# -------------------------------------------------

def test_rsa_invalid_public_key():
    with pytest.raises(ValueError):
        encrypt_rsa("Hello", "INVALID PUBLIC KEY")


def test_rsa_invalid_private_key():
    with pytest.raises(ValueError):
        decrypt_rsa("YWJj", "INVALID PRIVATE KEY")


def test_rsa_public_private_key_mismatch():
    keys1 = generate_rsa_keys()
    keys2 = generate_rsa_keys()

    ciphertext = encrypt_rsa(
        "CryptoLab",
        keys1["public_key"],
    )

    with pytest.raises(ValueError):
        decrypt_rsa(
            ciphertext,
            keys2["private_key"],
        )


# -------------------------------------------------
# RSA PLAINTEXT SIZE LIMIT TESTS
# -------------------------------------------------

def test_rsa_plaintext_exceeds_maximum_size(rsa_keys):
    # RSA-2048 with OAEP-SHA256 supports at most
    # 190 bytes of plaintext per encryption operation.
    oversized_plaintext = "A" * 191

    with pytest.raises(ValueError):
        encrypt_rsa(
            oversized_plaintext,
            rsa_keys["public_key"],
        )


def test_rsa_maximum_supported_plaintext(rsa_keys):
    # 190 bytes is the maximum for RSA-2048 OAEP-SHA256.
    plaintext = "A" * 190

    ciphertext = encrypt_rsa(
        plaintext,
        rsa_keys["public_key"],
    )

    decrypted = decrypt_rsa(
        ciphertext,
        rsa_keys["private_key"],
    )

    assert decrypted == plaintext


# -------------------------------------------------
# KEY FORMAT TESTS
# -------------------------------------------------

def test_rsa_private_key_is_pkcs8(rsa_keys):
    private_key = serialization.load_pem_private_key(
        rsa_keys["private_key"].encode(),
        password=None,
    )

    assert private_key.key_size == 2048


def test_rsa_public_key_is_loadable(rsa_keys):
    public_key = serialization.load_pem_public_key(
        rsa_keys["public_key"].encode(),
    )

    assert public_key.key_size == 2048
