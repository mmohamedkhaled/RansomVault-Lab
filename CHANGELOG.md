# Changelog

All notable changes to this project are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Ransom note now describes the mode actually used. It no longer mentions RSA
  after key file or password encryption, and it names an existing key file
  passed with `--keyfile`.
- `decrypt` now requires one of `--privkey`, `--keyfile` or `--password`,
  instead of reporting every file as failed.
- Truncated `.rvlt` files raise a clear `ValueError` instead of `IndexError`,
  `struct.error` or a misleading nonce error.
- `encrypt` and `decrypt` skip symbolic links, so they never read or write
  outside the chosen folder through a link.
- Private keys and key files are created readable only by their owner (0600).

### Changed
- CLI tests delete the originals before decrypting, so they really test
  recovery; rejection tests check specific exception types.
- RSA key type hints use `RSAPrivateKey` / `RSAPublicKey`; loading a non RSA
  key raises `ValueError`.
- Added pinned `requirements.txt` / `requirements-dev.txt`,
  `scripts/reproduce.sh`, and a CI job that runs it.
- Docs: removed claims that were not supported (specific ransomware families,
  per file keys in symmetric mode, scrypt strength) and added limitations.
- License and package author set to Mohamed Khaled.

## [1.0.0] - 2026-06-16

### Added
- `ransomvault` installable Python package (`src/` layout).
- AES-256-GCM authenticated file encryption (symmetric mode).
- RSA-4096 (OAEP+SHA-256) hybrid key wrapping — the realistic ransomware model.
- scrypt password-based key derivation.
- Versioned RVLT container format (v1 symmetric, v2 hybrid) with `RVLT` magic.
- Argparse CLI: `keygen`, `encrypt`, `decrypt` with `--pubkey`/`--privkey`,
  `--keyfile`, and `--password` flags.
- pytest suite: roundtrips, wrong-key rejection, GCM tamper detection, binary
  safety, CLI end-to-end, nested folders.
- `ruff` lint configuration.
- Documentation: `README.md`, `docs/architecture.md`, `docs/analysis.md`.

### Notes
- Educational/defensive tool only. Originals are always kept. No extortion,
  propagation, or destructive behavior.
