"""Core cryptography: AES-256-GCM, scrypt KDF, RSA-4096 key wrapping.

This module exposes both low-level primitives and high-level byte/file
operations. File-format packing is delegated to :mod:`ransomvault.container`.
"""

from __future__ import annotations

import os
from typing import Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import constants as C
from . import container as ctr

PasswordLike = Union[str, bytes]


def _oaep() -> asym_padding.OAEP:
    return asym_padding.OAEP(
        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _write_private(path: str, data: bytes) -> None:
    """Write secret material so that only the owner can read it (mode 0600 on POSIX)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    # os.open only applies the mode to new files; tighten an existing file too.
    os.chmod(path, 0o600)


# --------------------------------------------------------------------------- #
# Symmetric key handling
# --------------------------------------------------------------------------- #
def generate_key() -> bytes:
    """Return a cryptographically secure random 256-bit key."""
    return os.urandom(C.KEY_SIZE)


def derive_key(password: PasswordLike, salt: bytes) -> bytes:
    """Derive a 256-bit key from a password using scrypt (memory-hard)."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    kdf = Scrypt(
        salt=salt, length=C.KEY_SIZE, n=C.SCRYPT_N, r=C.SCRYPT_R, p=C.SCRYPT_P
    )
    return kdf.derive(password)


def load_keyfile(path: str) -> bytes:
    """Load a symmetric key file.

    A file of exactly 32 bytes is used as the key. Any other file is hashed
    with SHA-256 to give a 32 byte key (so any file can act as a key file).
    """
    with open(path, "rb") as fh:
        key = fh.read()
    if len(key) != C.KEY_SIZE:
        digest = hashes.Hash(hashes.SHA256())
        digest.update(key)
        key = digest.finalize()
    return key


def save_keyfile(path: str, key: bytes) -> None:
    """Write a symmetric key to disk, readable only by the owner."""
    _write_private(path, key)


# --------------------------------------------------------------------------- #
# RSA keypair handling
# --------------------------------------------------------------------------- #
def generate_rsa_keypair(bits: int = C.RSA_KEY_SIZE) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate an RSA keypair; returns (private_key, public_key)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return private_key, private_key.public_key()


def save_rsa_private_key(path: str, private_key: RSAPrivateKey) -> None:
    """Serialize an RSA private key to PEM (not passphrase protected), owner only."""
    data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _write_private(path, data)


def save_rsa_public_key(path: str, public_key: RSAPublicKey) -> None:
    """Serialize an RSA public key to PEM."""
    data = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(path, "wb") as fh:
        fh.write(data)


def load_rsa_private_key(path: str) -> RSAPrivateKey:
    """Load an RSA private key from PEM."""
    with open(path, "rb") as fh:
        key = serialization.load_pem_private_key(fh.read(), password=None)
    if not isinstance(key, RSAPrivateKey):
        raise ValueError(f"{path} is not an RSA private key")
    return key


def load_rsa_public_key(path: str) -> RSAPublicKey:
    """Load an RSA public key from PEM."""
    with open(path, "rb") as fh:
        key = serialization.load_pem_public_key(fh.read())
    if not isinstance(key, RSAPublicKey):
        raise ValueError(f"{path} is not an RSA public key")
    return key


# --------------------------------------------------------------------------- #
# Low-level primitives
# --------------------------------------------------------------------------- #
def aes_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM; returns (nonce, ciphertext+tag)."""
    nonce = os.urandom(C.NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def aes_decrypt(nonce: bytes, ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt AES-256-GCM; raises on wrong key or tampering."""
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def rsa_wrap(data: bytes, public_key: RSAPublicKey) -> bytes:
    """Wrap a small payload (e.g. an AES key) with an RSA public key (OAEP)."""
    return public_key.encrypt(data, _oaep())


def rsa_unwrap(wrapped: bytes, private_key: RSAPrivateKey) -> bytes:
    """Unwrap an OAEP-encrypted payload with the RSA private key."""
    return private_key.decrypt(wrapped, _oaep())


# --------------------------------------------------------------------------- #
# High-level byte operations
# --------------------------------------------------------------------------- #
def encrypt_bytes(
    data: bytes,
    key: bytes | None = None,
    password: PasswordLike | None = None,
) -> bytes:
    """Encrypt bytes into a v1 (symmetric) RVLT blob.

    A random salt is always stored, but it is only used when the key is
    derived from a password. With ``key=``, the given key is used directly.
    """
    salt = os.urandom(C.SALT_SIZE)
    if key is None and password is not None:
        key = derive_key(password, salt)
    if key is None:
        raise ValueError("Either key or password must be provided")
    nonce, ciphertext = aes_encrypt(data, key)
    return ctr.pack_symmetric(salt, nonce, ciphertext)


def decrypt_bytes(
    blob: bytes,
    key: bytes | None = None,
    password: PasswordLike | None = None,
) -> bytes:
    """Decrypt a v1 (symmetric) RVLT blob."""
    parsed = ctr.unpack(blob)
    if parsed.version != C.VERSION_SYMMETRIC:
        raise ValueError(
            "This file is hybrid-encrypted; use decrypt_bytes_hybrid with the RSA private key"
        )
    if key is None and password is not None:
        key = derive_key(password, parsed.salt)
    if key is None:
        raise ValueError("Either key or password must be provided")
    return aes_decrypt(parsed.nonce, parsed.ciphertext, key)


def encrypt_bytes_hybrid(data: bytes, public_key: RSAPublicKey) -> bytes:
    """Encrypt bytes into a v2 (hybrid) RVLT blob using an RSA public key."""
    file_key = generate_key()
    nonce, ciphertext = aes_encrypt(data, file_key)
    wrapped_key = rsa_wrap(file_key, public_key)
    return ctr.pack_hybrid(nonce, wrapped_key, ciphertext)


def decrypt_bytes_hybrid(blob: bytes, private_key: RSAPrivateKey) -> bytes:
    """Decrypt a v2 (hybrid) RVLT blob using the RSA private key."""
    parsed = ctr.unpack(blob)
    if parsed.version != C.VERSION_HYBRID:
        raise ValueError("This file is symmetric-encrypted; use decrypt_bytes instead")
    file_key = rsa_unwrap(parsed.wrapped_key, private_key)
    return aes_decrypt(parsed.nonce, parsed.ciphertext, file_key)


# --------------------------------------------------------------------------- #
# File-level convenience
# --------------------------------------------------------------------------- #
def encrypt_file(
    in_path: str, out_path: str, key: bytes | None = None, password: PasswordLike | None = None
) -> None:
    """Encrypt a file to ``out_path`` (symmetric)."""
    with open(in_path, "rb") as fh:
        data = fh.read()
    blob = encrypt_bytes(data, key=key, password=password)
    with open(out_path, "wb") as fh:
        fh.write(blob)


def decrypt_file(
    in_path: str, out_path: str, key: bytes | None = None, password: PasswordLike | None = None
) -> None:
    """Decrypt a file (symmetric)."""
    with open(in_path, "rb") as fh:
        blob = fh.read()
    data = decrypt_bytes(blob, key=key, password=password)
    with open(out_path, "wb") as fh:
        fh.write(data)


def encrypt_file_hybrid(in_path: str, out_path: str, public_key: RSAPublicKey) -> None:
    """Encrypt a file to ``out_path`` (hybrid)."""
    with open(in_path, "rb") as fh:
        data = fh.read()
    blob = encrypt_bytes_hybrid(data, public_key)
    with open(out_path, "wb") as fh:
        fh.write(blob)


def decrypt_file_hybrid(in_path: str, out_path: str, private_key: RSAPrivateKey) -> None:
    """Decrypt a file (hybrid)."""
    with open(in_path, "rb") as fh:
        blob = fh.read()
    data = decrypt_bytes_hybrid(blob, private_key)
    with open(out_path, "wb") as fh:
        fh.write(data)
