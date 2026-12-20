# RansomVault-Lab

A small Python teaching tool that shows how ransomware style hybrid encryption works (AES-256-GCM file encryption with RSA-4096 key wrapping), built so that every run can be reversed.

[![CI](https://github.com/mmohamedkhaled/RansomVault-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/mmohamedkhaled/RansomVault-Lab/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)

**This is not malware.** It never deletes files, never uses the network, and asks for no payment. It is meant for learning and for practicing recovery in a lab.

---

## The problem

Modern ransomware is hard to undo because of how it manages keys, not because of a special cipher. A common design is *hybrid encryption*: every file gets a fresh random symmetric key, and that key is encrypted ("wrapped") with the attacker's RSA public key. The victim holds only the public key, so they cannot unwrap any file key. Only the holder of the private key can recover the files.

Reading about this is easy; seeing it work end to end is more convincing. RansomVault-Lab lets you run the full cycle (generate keys, lock a folder, try to recover it) on your own test files, with the safety features that real malware leaves out.

## How it works

```
  file ──► random AES-256 key ──► AES-GCM ──► ciphertext
                  │
                  └─► RSA-4096 public key (OAEP) ──► wrapped key
                                                           │
                          .rvlt file ◄─────────────────────┘
```

There are three key modes:

| Mode | Command option | Key used for each file |
|---|---|---|
| Hybrid | `--pubkey` / `--privkey` | a fresh random AES-256 key per file, wrapped with RSA-4096 (OAEP with SHA-256) |
| Key file | `--keyfile PATH`, or no option | one random 256 bit key for all files, stored in a key file (an existing file of any other size is hashed with SHA-256 to make the key) |
| Password | `--password` | a key derived from the password with scrypt, using a fresh random salt per file |

In every mode, each file gets a fresh random 12 byte nonce, and AES-GCM rejects a wrong key or a changed ciphertext instead of returning garbage.

`encrypt` writes `<name>.rvlt` next to each file, **keeps the original**, and writes a clearly labeled note, `HOW_TO_DECRYPT.txt`, that matches the mode used. `decrypt` turns every `.rvlt` file back into a file with the original name.

See [`docs/architecture.md`](docs/architecture.md) for the exact file format, and [`docs/analysis.md`](docs/analysis.md) for a comparison with a C ransomware sample.

---

## Install and run

You need Python 3.12 for the pinned versions below (the package itself supports Python 3.9 or newer; see "Other ways to install").

### One command check

From a fresh clone, this creates `.venv`, installs the exact pinned versions, runs the linter and all tests, and runs a full demo:

```bash
git clone https://github.com/mmohamedkhaled/RansomVault-Lab.git
cd RansomVault-Lab
bash scripts/reproduce.sh
```

The demo works in a temporary folder. It generates an RSA keypair, encrypts three files, **deletes the originals**, decrypts, and checks with `cmp` that every file is restored byte for byte. If your default `python3` is not 3.11 or newer, run `PYTHON=python3.12 bash scripts/reproduce.sh`.

### Try it by hand

After the step above, use the same environment:

```bash
source .venv/bin/activate

# Make a test folder (ignored by git)
mkdir -p demo/target
echo "hello" > demo/target/notes.txt

# Hybrid mode
ransomvault keygen -o demo/keys
ransomvault encrypt demo/target --pubkey demo/keys/attacker_public.pem
rm demo/target/notes.txt
ransomvault decrypt demo/target --privkey demo/keys/attacker_private.pem
cat demo/target/notes.txt

# Key file mode (a new random key is saved to demo/my.key)
ransomvault encrypt demo/target --keyfile demo/my.key
ransomvault decrypt demo/target --keyfile demo/my.key

# Password mode (asks for the password; type the same one both times)
ransomvault encrypt demo/target --password
ransomvault decrypt demo/target --password
```

### Command reference

```
ransomvault keygen [-o OUT_DIR]             Generate an RSA-4096 keypair in OUT_DIR (default: .)
ransomvault encrypt FOLDER --pubkey PEM     Encrypt (hybrid)
ransomvault encrypt FOLDER --keyfile PATH   Encrypt (key file; created if PATH does not exist)
ransomvault encrypt FOLDER --password       Encrypt (password, scrypt)
ransomvault encrypt FOLDER                  Encrypt (key file written to recovery.rvkey
                                            in the folder that contains FOLDER)
ransomvault decrypt FOLDER --privkey PEM    Decrypt (hybrid)
ransomvault decrypt FOLDER --keyfile PATH   Decrypt (key file)
ransomvault decrypt FOLDER --password       Decrypt (password)
```

`decrypt` needs exactly one of `--privkey`, `--keyfile` or `--password`. Both commands walk all subfolders and skip symbolic links. Run any command with `--help` for details.

### Other ways to install

```bash
python3 -m venv .venv && source .venv/bin/activate

# Exact pinned versions (tested on Python 3.12)
pip install -r requirements-dev.txt
pip install --no-deps -e .

# Or version ranges from pyproject.toml (Python 3.9 or newer)
pip install -e ".[dev]"
```

Then run `pytest` for the tests and `ruff check src tests` for the linter.

---

## Results

These come from running `bash scripts/reproduce.sh` on Python 3.12 with the pinned versions:

- `ruff check src tests`: no problems found.
- `pytest`: **39 tests passed**, 0 failed.
- Demo: 3 of 3 files restored byte for byte after the originals were deleted.

What the tests check:

- Round trips for bytes, binary files, nested folders and all three CLI modes. The CLI tests delete the originals before decrypting, so a `decrypt` that did nothing would fail.
- Rejection with a specific error for a wrong key, a wrong password, a wrong RSA private key, a flipped bit in the ciphertext or the GCM tag, a bad header, and truncated files.
- The ransom note describes the mode that was actually used.
- Private keys and key files are created readable only by their owner (POSIX).
- Symbolic links inside the target folder are not followed.

There are no performance results; speed was not measured.

GitHub Actions runs the linter and tests on Python 3.9, 3.10, 3.11 and 3.12 (with the version ranges from `pyproject.toml`), and runs `scripts/reproduce.sh` on Python 3.12 (with the pins).

---

## Project layout

```
src/ransomvault/
  constants.py         file format markers, sizes and default file names
  container.py         RVLT file format: pack and unpack
  crypto.py            AES-256-GCM, scrypt, RSA-4096, byte and file operations
  cli.py               command line interface (keygen, encrypt, decrypt)
tests/                 pytest suite
scripts/reproduce.sh   one command install, lint, test and demo
docs/                  file format and design notes; comparison with a C sample
requirements.txt       pinned runtime versions
requirements-dev.txt   pinned runtime, test and lint versions
```

---

## Limitations

- **Teaching tool, not a security product.** The code has not been audited. Do not use it to protect real data.
- **Whole files are read into memory.** Very large files need as much RAM as their size.
- **The header is not authenticated.** The salt, nonce and wrapped key are not passed to AES-GCM as associated data. Changing the nonce or the wrapped key still makes decryption fail, and so does changing the salt in password mode. In key file mode the salt is not used, so a changed salt is **not** detected. The file name is not bound to the content either, so swapping two `.rvlt` files that use the same key is not detected.
- **Key file mode uses one key for all files.** Only the nonce changes per file. A 16 byte salt is stored in every symmetric file but is only used in password mode.
- **scrypt cost is modest.** The parameters are N=2^14, r=8, p=1. The [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) recommends at least N=2^17, r=8, p=1 (or N=2^14 only with p=5). Changing them would make old files unreadable, so they were left as they are.
- **The private key is not protected by a passphrase.** It is saved as plain PEM, readable only by its owner on POSIX systems. On Windows it is not restricted to its owner.
- **`decrypt` replaces files.** The restored file is written at the original path and replaces any file already there, including an original you edited after encrypting. Running `encrypt` again replaces existing `.rvlt` files. Neither command deletes files.
- **Key files inside the target folder get encrypted too.** If you keep `attacker_private.pem` or a key file inside the folder you encrypt, it is encrypted like any other file (the original is kept).
- **No password confirmation.** `encrypt --password` asks once, so a typo makes the files unrecoverable unless the originals are still there.
- **Only tested on Linux.** CI runs on Ubuntu. macOS and Windows have not been tested.
- **Python 3.9 has reached end of life.** It is still supported and tested, but the pinned versions need Python 3.11 or newer and were only tested on 3.12.
- **The C sample in `docs/analysis.md` is not included,** so its quoted code cannot be checked from this repository.

## Next steps

These are not implemented; they are possible improvements.

- Bind the header (and optionally the file name) to the ciphertext as AES-GCM associated data, in a new format version.
- Encrypt in chunks so large files do not need to fit in memory.
- Offer a passphrase for the saved private key, and ask for the password twice on `encrypt`.
- Raise the scrypt cost in a new format version that stores the parameters in the file.
- Run CI on macOS and Windows.

---

## Disclaimer

This software is provided **only for education and authorized research**.

- Use it only on systems and data you own, or in an isolated lab or virtual machine.
- It has no code that deletes files, spreads to other machines, or asks for payment.
- The author is not responsible for any misuse.

## License

[MIT](LICENSE). Provided "as is", without warranty of any kind.
