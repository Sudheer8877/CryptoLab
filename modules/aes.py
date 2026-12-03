from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.decrepit.ciphers import modes as decrepit_modes
import os
import base64
import binascii
import secrets
import string

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SUPPORTED_KEY_SIZES = (128, 192, 256)
SUPPORTED_KEY_FORMATS = ("Base64", "Hex", "UTF-8")


SUPPORTED_DATA_FORMATS = ("Base64", "Hex")


def _encode_data(data, data_format="Base64"):
    data_format = data_format.strip().upper()

    if data_format == "BASE64":
        return base64.b64encode(data).decode("utf-8")

    elif data_format == "HEX":
        return data.hex()

    raise ValueError("Choose Base64 or Hex data format")



def _decode_data(data, data_format="Base64"):
    if not isinstance(data, str):
        raise ValueError("Encoded data must be a string")

    data_format = data_format.strip().upper()

    try:
        if data_format == "BASE64":
            return base64.b64decode(data, validate=True)

        elif data_format == "HEX":
            return bytes.fromhex(data)

        else:
            raise ValueError("Choose Base64 or Hex data format")

    except (binascii.Error, ValueError) as error:
        raise ValueError("Invalid data format or encoding") from error



def _validate_key_size(key_size):
    if key_size not in SUPPORTED_KEY_SIZES:
        raise ValueError("AES key size must be 128, 192 or 256 bits")


def _decode_key(key, key_format="Base64"):
    if not isinstance(key, str) or not key:
        raise ValueError("Please provide an AES key")

    key_format = key_format.strip().upper()

    try:
        if key_format == "BASE64":
            raw_key = base64.b64decode(key, validate=True)

        elif key_format == "HEX":
            raw_key = bytes.fromhex(key)

        elif key_format in ("UTF-8", "UTF8"):
            raw_key = key.encode("utf-8")

        else:
            raise ValueError("Choose Base64, Hex or UTF-8 key format")

    except (binascii.Error, ValueError) as error:
        raise ValueError("Invalid key format or encoding") from error

    if len(raw_key) not in (16, 24, 32):
        raise ValueError(
            "AES key must contain exactly 16, 24 or 32 bytes "
            "(128, 192 or 256 bits)"
        )

    return raw_key


def generate_key(key_size=256, key_format="Base64"):
    _validate_key_size(key_size)

    key_length = key_size // 8
    key_format = key_format.strip().upper()

    if key_format == "BASE64":
        key = AESGCM.generate_key(bit_length=key_size)
        return base64.b64encode(key).decode("utf-8")

    elif key_format == "HEX":
        key = AESGCM.generate_key(bit_length=key_size)
        return key.hex()

    elif key_format in ("UTF-8", "UTF8"):
        # Generate cryptographically random printable ASCII characters.
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
        return "".join(
            secrets.choice(alphabet) for _ in range(key_length)
        )

    else:
        raise ValueError("Choose Base64, Hex or UTF-8 key format")


def encrypt_data(
    plaintext,
    key_b64,
    aad="",
    key_format="Base64",
    data_format="Base64"
):
    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string")

    if not isinstance(aad, str):
        raise TypeError("AAD must be a string")

    key = _decode_key(key_b64, key_format)

    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        aad.encode("utf-8") if aad else None
    )

    return {
        "nonce": _encode_data(nonce, data_format),
        "ciphertext": _encode_data(ciphertext, data_format)
    }


def decrypt_data(
    ciphertext_b64,
    nonce_b64,
    key_b64,
    aad="",
    key_format="Base64",
    data_format="Base64"
):
    if not isinstance(aad, str):
        raise TypeError("AAD must be a string")

    key = _decode_key(key_b64, key_format)

    ciphertext = _decode_data(ciphertext_b64, data_format)
    nonce = _decode_data(nonce_b64, data_format)

    if len(nonce) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes")

    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        aad.encode("utf-8") if aad else None
    )

    return plaintext.decode("utf-8")



def _derive_cbc_keys(master_key, salt):
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=len(master_key) + 32,
        salt=salt,
        info=b"CryptoSuite AES-CBC encrypt-then-MAC v1"
    ).derive(master_key)

    encryption_key = derived[:len(master_key)]
    authentication_key = derived[len(master_key):]

    return encryption_key, authentication_key


def _calculate_cbc_mac(authentication_key, salt, iv, ciphertext, aad):
    aad_bytes = aad.encode("utf-8")

    message = (
        b"CryptoSuite-CBC-v1"
        + len(aad_bytes).to_bytes(8, "big")
        + aad_bytes
        + salt
        + iv
        + ciphertext
    )

    mac = hmac.HMAC(authentication_key, hashes.SHA256())
    mac.update(message)

    return mac.finalize()


def encrypt_cbc(
    plaintext,
    key,
    aad="",
    key_format="Base64",
    data_format="Base64"
):
    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string")

    if not isinstance(aad, str):
        raise TypeError("AAD must be a string")

    master_key = _decode_key(key, key_format)

    salt = os.urandom(16)
    iv = os.urandom(16)

    encryption_key, authentication_key = _derive_cbc_keys(
        master_key, salt
    )

    # PKCS7 padding
    padder = padding.PKCS7(128).padder()
    padded_data = (
        padder.update(plaintext.encode("utf-8"))
        + padder.finalize()
    )

    # AES-CBC encryption
    cipher = Cipher(
        algorithms.AES(encryption_key),
        modes.CBC(iv)
    )

    encryptor = cipher.encryptor()

    ciphertext = (
        encryptor.update(padded_data)
        + encryptor.finalize()
    )

    # Authenticate the encrypted data
    tag = _calculate_cbc_mac(
        authentication_key, salt, iv, ciphertext, aad
    )

    return {
        "salt": _encode_data(salt, data_format),
        "iv": _encode_data(iv, data_format),
        "ciphertext": _encode_data(ciphertext, data_format),
        "tag": _encode_data(tag, data_format)
    }


def decrypt_cbc(
    ciphertext_b64,
    salt_b64,
    iv_b64,
    tag_b64,
    key,
    aad="",
    key_format="Base64",
    data_format="Base64"
):
    if not isinstance(aad, str):
        raise TypeError("AAD must be a string")

    master_key = _decode_key(key, key_format)

    ciphertext = _decode_data(ciphertext_b64, data_format)
    salt = _decode_data(salt_b64, data_format)
    iv = _decode_data(iv_b64, data_format)
    supplied_tag = _decode_data(tag_b64, data_format)

    if len(salt) != 16:
        raise ValueError("CBC salt must be 16 bytes")

    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")

    if len(ciphertext) == 0 or len(ciphertext) % 16 != 0:
        raise ValueError("Invalid AES-CBC ciphertext length")

    if len(supplied_tag) != 32:
        raise ValueError("Invalid HMAC-SHA256 authentication tag")

    encryption_key, authentication_key = _derive_cbc_keys(
        master_key, salt
    )

    # Verify authentication BEFORE decrypting
    expected_tag = _calculate_cbc_mac(
        authentication_key, salt, iv, ciphertext, aad
    )

    if not secrets.compare_digest(supplied_tag, expected_tag):
        raise ValueError(
            "Authentication failed: wrong key, modified data or AAD"
        )

    # AES-CBC decryption
    cipher = Cipher(
        algorithms.AES(encryption_key),
        modes.CBC(iv)
    )

    decryptor = cipher.decryptor()

    padded_plaintext = (
        decryptor.update(ciphertext)
        + decryptor.finalize()
    )

    # Remove PKCS7 padding
    unpadder = padding.PKCS7(128).unpadder()

    plaintext = (
        unpadder.update(padded_plaintext)
        + unpadder.finalize()
    )

    return plaintext.decode("utf-8")


# --------------------------------------------------
# AES CLASSIC MODES
# ECB, CTR, CFB and OFB
# Educational implementations
# --------------------------------------------------

SUPPORTED_CLASSIC_MODES = ("ECB", "CTR", "CFB", "OFB")



def encrypt_classic_mode(
    plaintext,
    key,
    mode="CTR",
    key_format="Base64",
    data_format="Base64"
):
    """
    Educational AES encryption for ECB, CTR, CFB and OFB.

    WARNING:
    These modes do not authenticate ciphertext.
    Do not use them for sensitive real-world data.
    Prefer AES-GCM or authenticated AES-CBC.
    """

    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string")

    mode = mode.strip().upper()

    if mode not in SUPPORTED_CLASSIC_MODES:
        raise ValueError("Choose ECB, CTR, CFB or OFB")

    raw_key = _decode_key(key, key_format)

    iv = None if mode == "ECB" else secrets.token_bytes(16)

    if mode == "ECB":
        cipher_mode = modes.ECB()

        padder = padding.PKCS7(128).padder()
        data = (
            padder.update(plaintext.encode("utf-8"))
            + padder.finalize()
        )

    elif mode == "CTR":
        cipher_mode = modes.CTR(iv)
        data = plaintext.encode("utf-8")

    elif mode == "CFB":
        cipher_mode = decrepit_modes.CFB(iv)
        data = plaintext.encode("utf-8")

    else:
        cipher_mode = decrepit_modes.OFB(iv)
        data = plaintext.encode("utf-8")

    cipher = Cipher(
        algorithms.AES(raw_key),
        cipher_mode
    )

    encryptor = cipher.encryptor()

    ciphertext = (
        encryptor.update(data)
        + encryptor.finalize()
    )

    return {
        "mode": mode,
        "iv": _encode_data(iv, data_format) if iv is not None else None,
        "ciphertext": _encode_data(ciphertext, data_format)
    }



def decrypt_classic_mode(
    ciphertext_b64,
    key,
    mode="CTR",
    iv_b64=None,
    key_format="Base64",
    data_format="Base64"
):
    """
    Educational AES decryption for ECB, CTR, CFB and OFB.

    These modes do not authenticate ciphertext.
    """

    mode = mode.strip().upper()

    if mode not in SUPPORTED_CLASSIC_MODES:
        raise ValueError("Choose ECB, CTR, CFB or OFB")

    raw_key = _decode_key(key, key_format)

    ciphertext = _decode_data(ciphertext_b64, data_format)

    if mode == "ECB":

        if iv_b64:
            raise ValueError("ECB does not use an IV")

        if not ciphertext or len(ciphertext) % 16 != 0:
            raise ValueError("Invalid AES-ECB ciphertext length")

        cipher_mode = modes.ECB()

    else:

        if not iv_b64:
            raise ValueError("This AES mode requires an IV")

        iv = _decode_data(iv_b64, data_format)

        if len(iv) != 16:
            raise ValueError("AES IV/counter must be 16 bytes")

        if mode == "CTR":
            cipher_mode = modes.CTR(iv)

        elif mode == "CFB":
            cipher_mode = decrepit_modes.CFB(iv)

        else:
            cipher_mode = decrepit_modes.OFB(iv)

    cipher = Cipher(
        algorithms.AES(raw_key),
        cipher_mode
    )

    decryptor = cipher.decryptor()

    decrypted_data = (
        decryptor.update(ciphertext)
        + decryptor.finalize()
    )

    if mode == "ECB":
        unpadder = padding.PKCS7(128).unpadder()

        decrypted_data = (
            unpadder.update(decrypted_data)
            + unpadder.finalize()
        )

    return decrypted_data.decode("utf-8")
