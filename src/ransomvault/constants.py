"""Package-wide constants: file-format markers, sizes, and default names."""

from __future__ import annotations

MAGIC = b"RVLT"
VERSION_SYMMETRIC = 1
VERSION_HYBRID = 2

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
WRAP_LEN_SIZE = 2

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1

RSA_KEY_SIZE = 4096

LOCKED_EXT = ".rvlt"
NOTE_NAME = "HOW_TO_DECRYPT.txt"
KEYFILE_NAME = "recovery.rvkey"
PUBKEY_NAME = "attacker_public.pem"
PRIVKEY_NAME = "attacker_private.pem"
