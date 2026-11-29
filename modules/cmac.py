
import base64
import binascii

from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.exceptions import InvalidSignature


SUPPORTED_KEY_FORMATS = ("Base64", "Hex", "UTF-8")
SUPPORTED_KEY_SIZES = (16, 24, 32)
CMAC_TAG_SIZE = 16


def _decode_key(key, key_format="Base64"):
    """Decode and validate an AES key."""

    if not isinstance(key, str):
        raise ValueError("Key must be a string.")

    if not key:
        raise ValueError("Key cannot be empty.")

    if key_format not in SUPPORTED_KEY_FORMATS:
        raise ValueError("Unsupported key format.")

    try:
        if key_format == "Base64":
            raw_key = base64.b64decode(key, validate=True)

        elif key_format == "Hex":
            raw_key = bytes.fromhex(key)

        else:
            raw_key = key.encode("utf-8")

    except (ValueError, binascii.Error):
        raise ValueError("Invalid key encoding.")

    if len(raw_key) not in SUPPORTED_KEY_SIZES:
        raise ValueError(
            "AES key must be 128, 192 or 256 bits "
            "(16, 24 or 32 bytes)."
        )

    return raw_key


def generate_cmac(message, key, key_format="Base64"):
    """
    Generate an AES-CMAC authentication tag.

    Returns the authentication tag in Base64 format.
    """

    if not isinstance(message, str):
        raise ValueError("Message must be a string.")

    raw_key = _decode_key(key, key_format)

    try:
        message_bytes = message.encode("utf-8")

        cmac_instance = cmac.CMAC(
            algorithms.AES(raw_key)
        )

        cmac_instance.update(message_bytes)

        tag = cmac_instance.finalize()

        return base64.b64encode(tag).decode("utf-8")

    except Exception as error:
        raise ValueError("CMAC generation failed.") from error


def verify_cmac(message, key, tag, key_format="Base64"):
    """
    Verify an AES-CMAC authentication tag.

    Returns True if the tag is valid, otherwise False.
    """

    if not isinstance(message, str):
        raise ValueError("Message must be a string.")

    if not isinstance(tag, str) or not tag:
        raise ValueError("Authentication tag is required.")

    raw_key = _decode_key(key, key_format)

    try:
        tag_bytes = base64.b64decode(
            tag,
            validate=True
        )

    except (ValueError, binascii.Error):
        raise ValueError("Invalid Base64 authentication tag.")

    if len(tag_bytes) != CMAC_TAG_SIZE:
        raise ValueError("Invalid CMAC tag length.")

    try:
        cmac_instance = cmac.CMAC(
            algorithms.AES(raw_key)
        )

        cmac_instance.update(message.encode("utf-8"))

        cmac_instance.verify(tag_bytes)

        return True

    except InvalidSignature:
        return False

    except Exception as error:
        raise ValueError("CMAC verification failed.") from error
