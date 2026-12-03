
import hashlib
import io

import pytest

from modules.hashing import (
    hash_text,
    hash_file,
    SUPPORTED_ALGORITHMS,
)


# ==========================================
# TEXT HASHING TESTS
# ==========================================

@pytest.mark.parametrize(
    "algorithm, hashlib_name, expected_length",
    [
        ("SHA-256", "sha256", 64),
        ("SHA-384", "sha384", 96),
        ("SHA-512", "sha512", 128),
    ],
)
def test_supported_text_algorithms(
    algorithm, hashlib_name, expected_length
):
    result = hash_text("CryptoLab", algorithm)

    expected = hashlib.new(
        hashlib_name, b"CryptoLab"
    ).hexdigest()

    assert result == expected
    assert len(result) == expected_length


def test_empty_input():
    assert hash_text("", "SHA-256") == hashlib.sha256(b"").hexdigest()


def test_unicode_input():
    text = "CryptoLab 🔐 नमस्ते 世界"

    result = hash_text(text, "SHA-256")

    expected = hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()

    assert result == expected


def test_long_text():
    text = "CryptoLab " * 100000

    result = hash_text(text, "SHA-256")

    assert result == hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def test_repeated_text_produces_same_hash():
    text = "Consistent hashing"

    assert hash_text(text, "SHA-256") == hash_text(
        text, "SHA-256"
    )


def test_different_text_produces_different_hash():
    assert hash_text("Hello", "SHA-256") != hash_text(
        "World", "SHA-256"
    )


def test_hash_is_lowercase_hexadecimal():
    result = hash_text("CryptoLab", "SHA-512")

    assert result == result.lower()
    assert all(c in "0123456789abcdef" for c in result)


# ==========================================
# TEXT VALIDATION TESTS
# ==========================================

@pytest.mark.parametrize(
    "algorithm",
    ["MD5", "SHA-1", "sha256", "SHA-1024", "", None],
)
def test_unsupported_text_algorithm(algorithm):
    with pytest.raises(ValueError):
        hash_text("CryptoLab", algorithm)


@pytest.mark.parametrize(
    "invalid_text",
    [None, 123, 12.5, b"CryptoLab", [], {}, True],
)
def test_invalid_text_type(invalid_text):
    with pytest.raises(TypeError):
        hash_text(invalid_text, "SHA-256")


def test_supported_algorithms_dictionary():
    assert SUPPORTED_ALGORITHMS == {
        "SHA-256": "sha256",
        "SHA-384": "sha384",
        "SHA-512": "sha512",
    }


# ==========================================
# FILE HASHING TESTS
# ==========================================

@pytest.mark.parametrize(
    "algorithm, hashlib_name, expected_length",
    [
        ("SHA-256", "sha256", 64),
        ("SHA-384", "sha384", 96),
        ("SHA-512", "sha512", 128),
    ],
)
def test_file_hash_all_algorithms(
    algorithm, hashlib_name, expected_length
):
    file = io.BytesIO(b"CryptoLab file testing")

    result = hash_file(file, algorithm)

    expected = hashlib.new(
        hashlib_name, b"CryptoLab file testing"
    ).hexdigest()

    assert result == expected
    assert len(result) == expected_length


def test_empty_file_hash():
    file = io.BytesIO(b"")

    result = hash_file(file, "SHA-256")

    assert result == hashlib.sha256(b"").hexdigest()


def test_unicode_file_content():
    content = "CryptoLab 🔐 नमस्ते 世界".encode("utf-8")
    file = io.BytesIO(content)

    result = hash_file(file, "SHA-256")

    assert result == hashlib.sha256(content).hexdigest()


def test_large_file_hash():
    content = b"CryptoLab large file test " * 100000
    file = io.BytesIO(content)

    result = hash_file(file, "SHA-256")

    assert result == hashlib.sha256(content).hexdigest()


def test_file_larger_than_one_megabyte():
    content = b"A" * (1024 * 1024 + 100)
    file = io.BytesIO(content)

    result = hash_file(file, "SHA-256")

    assert result == hashlib.sha256(content).hexdigest()


def test_file_pointer_reset_after_hashing():
    file = io.BytesIO(b"CryptoLab")

    hash_file(file, "SHA-256")

    assert file.tell() == 0


def test_file_pointer_reset_before_hashing():
    file = io.BytesIO(b"CryptoLab")
    file.seek(5)

    result = hash_file(file, "SHA-256")

    expected = hashlib.sha256(b"CryptoLab").hexdigest()

    assert result == expected
    assert file.tell() == 0


def test_file_hash_is_deterministic():
    content = b"Repeated file hashing"
    file = io.BytesIO(content)

    first = hash_file(file, "SHA-256")
    second = hash_file(file, "SHA-256")

    assert first == second


def test_different_files_produce_different_hashes():
    file1 = io.BytesIO(b"File One")
    file2 = io.BytesIO(b"File Two")

    assert hash_file(file1, "SHA-256") != hash_file(
        file2, "SHA-256"
    )


# ==========================================
# FILE VALIDATION TESTS
# ==========================================

@pytest.mark.parametrize(
    "algorithm",
    ["MD5", "SHA-1", "sha256", "", None],
)
def test_unsupported_file_algorithm(algorithm):
    file = io.BytesIO(b"CryptoLab")

    with pytest.raises(ValueError):
        hash_file(file, algorithm)


def test_file_read_in_multiple_chunks():
    content = b"X" * (2 * 1024 * 1024 + 50)
    file = io.BytesIO(content)

    result = hash_file(file, "SHA-256")

    assert result == hashlib.sha256(content).hexdigest()
    assert file.tell() == 0


def test_hash_file_with_read_error():
    class BrokenFile:
        def seek(self, position):
            pass

        def read(self, size):
            raise OSError("Simulated file read failure")

    with pytest.raises(OSError):
        hash_file(BrokenFile(), "SHA-256")
