"""Tests for symmetric (v1) crypto: AES-256-GCM + scrypt + container format."""

import pytest
from cryptography.exceptions import InvalidTag

from ransomvault import constants as C
from ransomvault import container, crypto


def test_aes_roundtrip():
    key = crypto.generate_key()
    nonce, ciphertext = crypto.aes_encrypt(b"hello world", key)
    assert crypto.aes_decrypt(nonce, ciphertext, key) == b"hello world"


def test_generate_key_length():
    assert len(crypto.generate_key()) == C.KEY_SIZE


def test_symmetric_roundtrip_with_key():
    key = crypto.generate_key()
    blob = crypto.encrypt_bytes(b"secret data", key=key)
    assert crypto.decrypt_bytes(blob, key=key) == b"secret data"


def test_symmetric_roundtrip_with_password():
    blob = crypto.encrypt_bytes(b"secret data", password="correct horse")
    assert crypto.decrypt_bytes(blob, password="correct horse") == b"secret data"


def test_symmetric_requires_key_or_password():
    with pytest.raises(ValueError):
        crypto.encrypt_bytes(b"data")


def test_wrong_key_is_rejected():
    blob = crypto.encrypt_bytes(b"data", key=crypto.generate_key())
    with pytest.raises(InvalidTag):
        crypto.decrypt_bytes(blob, key=crypto.generate_key())


def test_wrong_password_is_rejected():
    blob = crypto.encrypt_bytes(b"data", password="right")
    with pytest.raises(InvalidTag):
        crypto.decrypt_bytes(blob, password="wrong")


def test_tamper_is_detected():
    key = crypto.generate_key()
    blob = bytearray(crypto.encrypt_bytes(b"data", key=key))
    blob[-1] ^= 0x01  # flip a bit in the GCM tag
    with pytest.raises(InvalidTag):
        crypto.decrypt_bytes(bytes(blob), key=key)


def test_bad_magic_rejected():
    with pytest.raises(ValueError):
        container.unpack(b"XXXX" + b"\x01" + b"\x00" * 100)


def test_ciphertext_tamper_is_detected():
    key = crypto.generate_key()
    blob = bytearray(crypto.encrypt_bytes(b"some longer data", key=key))
    header = len(C.MAGIC) + 1 + C.SALT_SIZE + C.NONCE_SIZE
    blob[header] ^= 0x01  # flip a bit in the first ciphertext byte
    with pytest.raises(InvalidTag):
        crypto.decrypt_bytes(bytes(blob), key=key)


@pytest.mark.parametrize("length", [4, 5, 20, 40])
def test_truncated_blob_rejected(length):
    blob = crypto.encrypt_bytes(b"data", key=crypto.generate_key())
    with pytest.raises(ValueError, match="Truncated"):
        container.unpack(blob[:length])


def test_symmetric_container_version_byte():
    blob = crypto.encrypt_bytes(b"x", key=crypto.generate_key())
    assert blob[: len(C.MAGIC)] == C.MAGIC
    assert blob[len(C.MAGIC)] == C.VERSION_SYMMETRIC


def test_binary_file_roundtrip(tmp_path):
    payload = bytes(range(256)) * 8
    src = tmp_path / "blob.bin"
    src.write_bytes(payload)
    out = tmp_path / "blob.bin.rvlt"
    restored = tmp_path / "blob.restored"

    key = crypto.generate_key()
    crypto.encrypt_file(str(src), str(out), key=key)
    crypto.decrypt_file(str(out), str(restored), key=key)

    assert restored.read_bytes() == payload
