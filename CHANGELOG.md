# Changelog

All notable changes to this project are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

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
- Educational/defensive tool only. Originals are always kept; recovery keys are
  always generated locally. No extortion, propagation, or destructive behavior.
