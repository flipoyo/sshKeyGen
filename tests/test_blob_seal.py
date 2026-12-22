"""A1, the sealed blob: variable size, its own magic, never a UniversalKey, frozen layout."""

import struct

import pytest

from sshKeyGen import KeyGen, KeyGenError, UniversalKeyError
from sshKeyGen.keygen import BACKUP_INFO, BLOB_MAGIC, BLOB_MAX, CRYPT_INFO

from .conftest import LOGIN, PASSWORD


def test_constants_are_frozen():
    assert BACKUP_INFO == b"gk/backup/v1"
    assert BLOB_MAGIC == b"GKB1"
    assert BLOB_MAX == 256 * 1024 * 1024


@pytest.mark.parametrize("size", [0, 1, 100, 8191, 8192, 100_000])
def test_roundtrip_has_the_frozen_layout(kg, size):
    payload = bytes(range(256)) * (size // 256 + 1)
    payload = payload[:size]
    sealed = kg.blob_seal(BACKUP_INFO, payload)
    assert len(sealed) == 24 + size + 16  # no padding to a level
    assert sealed[:4] == b"GKB1"
    assert struct.unpack(">Q", sealed[16:24])[0] == size
    assert kg.blob_open(BACKUP_INFO, sealed) == payload


def test_a_fresh_nonce_each_time(kg):
    assert kg.blob_seal(BACKUP_INFO, b"x") != kg.blob_seal(BACKUP_INFO, b"x")


def test_layout_is_checked_with_an_independent_decryption(kg):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    sealed = kg.blob_seal(BACKUP_INFO, b"payload")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"gk/backup/v1").derive(kg.seed)
    assert ChaCha20Poly1305(key).decrypt(sealed[4:16], sealed[24:], sealed[:24]) == b"payload"


def test_every_failure_has_one_text(kg):
    sealed = kg.blob_seal(BACKUP_INFO, b"secret payload")
    other = KeyGen(LOGIN, PASSWORD + " other")
    flipped = [sealed[:i] + bytes([sealed[i] ^ 1]) + sealed[i + 1:] for i in range(len(sealed))]
    cases = [
        (kg, CRYPT_INFO, sealed),  # another purpose
        (kg, b"", sealed),
        (other, BACKUP_INFO, sealed),  # another password
        (kg, BACKUP_INFO, sealed[:-1]),  # short
        (kg, BACKUP_INFO, sealed + b"\0"),  # odd
        (kg, BACKUP_INFO, sealed[:10]),
        (kg, BACKUP_INFO, b""),
        (kg, BACKUP_INFO, b"XXXX" + sealed[4:]),  # magic
        *[(kg, BACKUP_INFO, f) for f in flipped],  # one changed bit anywhere: magic, nonce, length, data, tag
    ]
    for who, info, blob in cases:
        with pytest.raises(UniversalKeyError) as caught:
            who.blob_open(info, blob)
        assert str(caught.value) == "sealed blob does not open"


def test_a_huge_declared_length_is_refused_before_decrypting(kg):
    sealed = kg.blob_seal(BACKUP_INFO, b"x")
    forged = sealed[:16] + struct.pack(">Q", BLOB_MAX + 1) + sealed[24:]
    with pytest.raises(UniversalKeyError, match="sealed blob does not open"):
        kg.blob_open(BACKUP_INFO, forged)


def test_empty_info_and_oversize_payload_are_refused(kg, monkeypatch):
    with pytest.raises(KeyGenError):
        kg.blob_seal(b"", b"x")
    monkeypatch.setattr("sshKeyGen.keygen.BLOB_MAX", 10)
    with pytest.raises(KeyGenError):
        kg.blob_seal(BACKUP_INFO, bytes(11))
    assert kg.blob_open(BACKUP_INFO, kg.blob_seal(BACKUP_INFO, bytes(10))) == bytes(10)


def test_a_blob_is_never_a_universal_key_or_the_crypt_store(kg):
    from sshKeyGen import SshKey

    blob = kg.blob_seal(BACKUP_INFO, b"x" * 8000)
    with pytest.raises(UniversalKeyError):
        kg.universal_open(blob)
    kg.universal_add(SshKey("a", "r", "k"))
    kg.crypt_add("o/n", b"key")
    with pytest.raises(UniversalKeyError):
        kg.blob_open(BACKUP_INFO, kg.universal_path().read_bytes())
    with pytest.raises(UniversalKeyError):
        kg.blob_open(CRYPT_INFO, kg.crypt_path().read_bytes())
    with pytest.raises(UniversalKeyError):
        kg._open(CRYPT_INFO, blob, "crypt store")
