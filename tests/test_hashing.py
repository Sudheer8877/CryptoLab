
from modules.hashing import hash_text


def test_sha256():

    result = hash_text("abc", "SHA-256")

    expected = (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )

    assert result == expected


def test_sha384():

    result = hash_text("abc", "SHA-384")

    assert len(result) == 96


def test_sha512():

    result = hash_text("abc", "SHA-512")

    assert len(result) == 128


def test_empty_input():

    result = hash_text("", "SHA-256")

    assert len(result) == 64
