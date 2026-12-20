"""Tests for the hybrid (v2) crypto: per-file AES key wrapped by RSA-4096."""

import pytest

from ransomvault import constants as C
from ransomvault import crypto


@pytest.fixture(scope="module")
def keypair():
    return crypto.generate_rsa_keypair()


def test_hybrid_roundtrip_text(keypair):
    priv, pub = keypair
    blob = crypto.encrypt_bytes_hybrid(b"top secret", pub)
    assert crypto.decrypt_bytes_hybrid(blob, priv) == b"top secret"


def test_hybrid_roundtrip_binary(keypair):
    priv, pub = keypair
    data = bytes(range(256)) * 16
    blob = crypto.encrypt_bytes_hybrid(data, pub)
    assert crypto.decrypt_bytes_hybrid(blob, priv) == data


def test_hybrid_container_version_byte(keypair):
    _, pub = keypair
    blob = crypto.encrypt_bytes_hybrid(b"x", pub)
    assert blob[: len(C.MAGIC)] == C.MAGIC
    assert blob[len(C.MAGIC)] == C.VERSION_HYBRID


def test_hybrid_wrong_private_key_rejected():
    pub_a = crypto.generate_rsa_keypair()[1]
    priv_b = crypto.generate_rsa_keypair()[0]
    blob = crypto.encrypt_bytes_hybrid(b"data", pub_a)
    with pytest.raises(ValueError):  # RSA-OAEP unwrap fails
        crypto.decrypt_bytes_hybrid(blob, priv_b)


@pytest.mark.parametrize("cut", [10, 20, 100])
def test_hybrid_truncated_blob_rejected(keypair, cut):
    priv, pub = keypair
    blob = crypto.encrypt_bytes_hybrid(b"data", pub)
    with pytest.raises(ValueError, match="Truncated"):
        crypto.decrypt_bytes_hybrid(blob[:cut], priv)


def test_hybrid_file_roundtrip(keypair, tmp_path):
    priv, pub = keypair
    payload = b"\x89PNG\r\n\x1a\n" + bytes(range(200))
    src = tmp_path / "img.png"
    src.write_bytes(payload)
    enc = tmp_path / "img.png.rvlt"
    dec = tmp_path / "img.restored"

    crypto.encrypt_file_hybrid(str(src), str(enc), pub)
    crypto.decrypt_file_hybrid(str(enc), str(dec), priv)

    assert dec.read_bytes() == payload


def test_decrypt_bytes_rejects_hybrid_without_private_key():
    pub = crypto.generate_rsa_keypair()[1]
    blob = crypto.encrypt_bytes_hybrid(b"x", pub)
    with pytest.raises(ValueError):
        crypto.decrypt_bytes(blob, key=crypto.generate_key())
