# RansomVault-Lab

> An educational Python toolkit for studying **modern file encryption** and the
> **ransomware crypto model** — AES-256-GCM authenticated encryption with an
> RSA-4096 hybrid key scheme (the same architecture real ransomware uses).

[![CI](https://github.com/mmohamedkhaled/RansomVault-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/mmohamedkhaled/RansomVault-Lab/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Code style](https://img.shields.io/badge/code%20style-ruff-black)

**RansomVault** is *not* malware. It is a security-education toolkit that lets
you explore, hands-on, how file encryption and the hybrid key-exchange model
work — and why recovery is impossible without the right key. Originals are
**always kept**, recovery keys are **always generated locally**, and there is no
extortion, propagation, or destructive behavior by design.

---

## What makes it different

- **Realistic crypto core.** Per-file random AES-256-GCM keys, each wrapped by
  an RSA-4096 public key (OAEP+SHA-256) — the exact hybrid model used by
  WannaCry, LockBit, and REvil.
- **Authenticated encryption.** Tampering, truncation, and wrong keys are
  *detected* and rejected, never silently accepted.
- **Two key models.** Symmetric (`--keyfile` / `--password`) and hybrid RSA
  (`--pubkey` / `--privkey`).
- **Safe by design.** No deletion, no network, no extortion — see the
  [Disclaimer](#disclaimer).
- **Properly packaged.** Installable package, typed, documented, and tested.

---

## Quickstart

```bash
git clone https://github.com/mmohamedkhaled/RansomVault-Lab.git
cd RansomVault-Lab
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### Hybrid flow (the realistic ransomware model)

```bash
# 1. Generate an RSA-4096 keypair (once)
ransomvault keygen
#   -> attacker_public.pem   (used to encrypt)
#   -> attacker_private.pem  (needed to recover)

# 2. "Attack": encrypt a folder with the public key
ransomvault encrypt ./target --pubkey attacker_public.pem
#   -> each file becomes <name>.rvlt, originals kept
#   -> HOW_TO_DECRYPT.txt dropped in the folder

# 3. "Defense": recover with the private key
ransomvault decrypt ./target --privkey attacker_private.pem
#   -> every .rvlt file is restored
```

### Symmetric alternatives

```bash
ransomvault encrypt ./target --password            # scrypt-derived key
ransomvault decrypt ./target --password

ransomvault encrypt ./target --keyfile my.key      # random key saved to my.key
ransomvault decrypt ./target --keyfile my.key
```

---

## CLI reference

```
ransomvault keygen [-o OUT_DIR]                      Generate an RSA-4096 keypair
ransomvault encrypt FOLDER --pubkey PEM              Encrypt (hybrid)
ransomvault encrypt FOLDER --keyfile PATH            Encrypt (symmetric key)
ransomvault encrypt FOLDER --password                Encrypt (scrypt password)
ransomvault decrypt FOLDER --privkey PEM             Decrypt (hybrid)
ransomvault decrypt FOLDER --keyfile PATH            Decrypt (symmetric key)
ransomvault decrypt FOLDER --password                Decrypt (scrypt password)
```

Run any command with `--help` for details.

---

## How it works

```
  file ──► random AES-256 key ──► AES-GCM ──► ciphertext
                  │
                  └─► RSA-4096 public key (OAEP) ──► wrapped key
                                                           │
                          .rvlt file ◄─────────────────────┘
```

Recovery requires the **RSA private key** to unwrap the AES key. The victim,
holding only the public key, cannot decrypt — this is exactly how real
ransomware holds victims hostage, modeled here safely. See
[`docs/architecture.md`](docs/architecture.md) for the full format spec and
[`docs/analysis.md`](docs/analysis.md) for a comparison against a real C
ransomware sample.

---

## Project layout

```
src/ransomvault/     installable package
  constants.py       magic, sizes, version numbers
  container.py       RVLT blob pack/unpack
  crypto.py          AES-256-GCM, scrypt, RSA-4096, byte/file ops
  cli.py             argparse CLI
tests/               pytest suite (roundtrips, wrong-key, tamper, binary, CLI)
docs/                architecture + comparative analysis
```

## Development

```bash
pytest                 # run the test suite
ruff check src tests   # lint
```

## Requirements

- Python ≥ 3.9
- [`cryptography`](https://cryptography.org/) ≥ 41.0

---

## Disclaimer

This software is provided **strictly for educational and authorized research
purposes**.

- Use it **only on systems and data you own**, or in an isolated lab/VM.
- It contains **no destructive, self-propagating, or extortion** capabilities.
- The author is **not responsible** for any misuse.

If you are looking for actual malware, this is not it — by design. 

## License

[MIT](LICENSE) — provided "as is", without warranty of any kind.
