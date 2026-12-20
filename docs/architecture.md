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
- **A fresh random nonce for every file.** The static IV failure mode of the
  C sample in `analysis.md` cannot happen here. In hybrid mode each file also
  gets its own random AES key.
- **Two key models**:
  - *Symmetric*: one random key for all files (key file), or a key derived
    from a password with scrypt and a fresh salt per file.
  - *Hybrid*: a random AES key per file, wrapped by an RSA public key, so the
    files can only be recovered with the private key.

## The RVLT container format

Every encrypted file begins with a 4-byte magic `RVLT` followed by a 1-byte
version that selects the layout.

### Version 1 — symmetric

```
+--------+-------+----------+-----------+-----------------------+
| RVLT   | 0x01  | salt[16] | nonce[12] | ciphertext + GCM tag  |
+--------+-------+----------+-----------+-----------------------+
```

Used by `--keyfile` / `--password` (and by `encrypt` with no key option). The
salt is always written, but it is only used in password mode, as the scrypt
salt. In key file mode the key is used directly and the salt is ignored. The
nonce is fresh per file.

### Version 2 — hybrid (RSA)

```
+--------+-------+-----------+---------------+----------------------+-----------------------+
| RVLT   | 0x02  | nonce[12] | wkey_len[2]   | wrapped_key[N]       | ciphertext + GCM tag  |
+--------+-------+-----------+---------------+----------------------+-----------------------+
```

Used by `--pubkey`. A fresh 256-bit AES key encrypts the file; that AES key is
then wrapped with RSA-4096 (OAEP+SHA-256) and stored alongside the ciphertext.
`wkey_len` is a big endian uint16 giving the length of the wrapped key.

### Parsing checks

`container.unpack` raises `ValueError` for a wrong magic value, an unknown
version, or a blob shorter than its header says (a truncated file). The header
is **not** passed to AES-GCM as associated data, so changes to it are only
caught indirectly: a changed nonce, wrapped key, or (password mode) salt makes
decryption fail, but a changed salt in key file mode is not detected.

## Key flow

### Hybrid encryption (the realistic model)

```
  file ──► random AES-256 key ──► AES-GCM ──► ciphertext
                  │
                  └─► RSA-4096 public key (OAEP) ──► wrapped key
                                                           │
                          RVLT blob ◄──────────────────────┘
```

Recovery requires the **RSA private key** to unwrap the AES key. Someone who
holds only the public key cannot decrypt. That is why the hybrid design is
used by ransomware; here it is modeled safely: originals are kept, and when
you use `keygen` the private key is generated locally, so recovery is possible.

## Cryptographic parameters

| Primitive | Choice | Rationale |
|---|---|---|
| File cipher | AES-256-GCM | Industry standard; authenticated |
| Key wrap | RSA-4096, OAEP+SHA-256 | Modern, secure padding |
| Password KDF | scrypt (N=2^14, r=8, p=1) | Memory hard, which slows GPU/ASIC guessing; below the current OWASP minimum of N=2^17 (see README, Limitations) |
| Nonce | 12 bytes, `os.urandom` per file | Mandatory for GCM; no reuse |
| Salt | 16 bytes, `os.urandom` per file | Password mode: a different derived key per file. Unused in key file mode |

Ransomware commonly uses this kind of hybrid design (a symmetric file cipher
whose keys are wrapped with an asymmetric public key), although the exact
ciphers differ between families and versions. The difference between this tool
and malware is not the cryptography but the **behavior** (destroying files,
spreading, extortion), which RansomVault deliberately leaves out.

## CLI safety behavior

- `encrypt` never deletes the original; `decrypt` never deletes the `.rvlt` file.
- `decrypt` writes the restored file at the original path, replacing any file there.
- Both commands skip symbolic links, so they never read or write outside the
  chosen folder through a link.
- Private keys and key files are created with mode 0600 (owner only) on POSIX.
