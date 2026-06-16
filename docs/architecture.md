# Architecture

RansomVault is split into small, testable modules:

```
src/ransomvault/
├── __init__.py     # version + public API
├── constants.py    # magic header, sizes, version numbers, file names
├── container.py    # RVLT blob pack/unpack (the file format)
├── crypto.py       # AES-256-GCM, scrypt KDF, RSA-4096, high-level byte/file ops
└── cli.py          # argparse CLI (keygen / encrypt / decrypt)
```

## Design principles

- **Separation of concerns.** Crypto primitives (`crypto.py`) are decoupled from
  the file format (`container.py`), so each can be tested independently.
- **Authenticated encryption everywhere.** AES-256-GCM detects tampering and
  wrong keys rather than producing silent garbage.
- **Random per-file keys & nonces.** No reuse — the textbook failure mode of
  CBC-with-static-IV is structurally impossible here.
- **Two key models**, both realistic:
  - *Symmetric* — a random key or a scrypt-derived password.
  - *Hybrid* — a per-file AES key wrapped by an RSA public key (the real
    ransomware model; recoverable only with the private key).

## The RVLT container format

Every encrypted file begins with a 4-byte magic `RVLT` followed by a 1-byte
version that selects the layout.

### Version 1 — symmetric

```
+--------+-------+----------+-----------+-----------------------+
| RVLT   | 0x01  | salt[16] | nonce[12] | ciphertext + GCM tag  |
+--------+-------+----------+-----------+-----------------------+
```

Used by `--keyfile` / `--password`. The salt enables scrypt key derivation; the
nonce is fresh per file.

### Version 2 — hybrid (RSA)

```
+--------+-------+-----------+---------------+----------------------+-----------------------+
| RVLT   | 0x02  | nonce[12] | wkey_len[2]   | wrapped_key[N]       | ciphertext + GCM tag  |
+--------+-------+-----------+---------------+----------------------+-----------------------+
```

Used by `--pubkey`. A fresh 256-bit AES key encrypts the file; that AES key is
then wrapped with RSA-4096 (OAEP+SHA-256) and stored alongside the ciphertext.
`wkey_len` is a big-endian uint16 giving the length of the wrapped key.

## Key flow

### Hybrid encryption (the realistic model)

```
  file ──► random AES-256 key ──► AES-GCM ──► ciphertext
                  │
                  └─► RSA-4096 public key (OAEP) ──► wrapped key
                                                           │
                          RVLT blob ◄──────────────────────┘
```

Recovery requires the **RSA private key** to unwrap the AES key. The victim,
holding only the public key, cannot decrypt — this is exactly how real
ransomware holds victims hostage, modeled here safely (originals are kept, and
the private key is generated locally so recovery is always possible).

## Cryptographic parameters

| Primitive | Choice | Rationale |
|---|---|---|
| File cipher | AES-256-GCM | Industry standard; authenticated |
| Key wrap | RSA-4096, OAEP+SHA-256 | Modern, secure padding |
| Password KDF | scrypt (N=2^14, r=8, p=1) | Memory-hard; resists GPU/ASIC brute force |
| Nonce | 12 bytes, `os.urandom` per file | Mandatory for GCM; no reuse |
| Salt | 16 bytes, `os.urandom` per file | Prevents key reuse across files |

These are the same libraries and primitives used by real ransomware families
(WannaCry, LockBit, REvil) — all of which use AES + RSA via OpenSSL/CryptoAPI.
The difference is not the cryptography but the **operational behavior**
(destruction, propagation, extortion), which RansomVault intentionally omits.
