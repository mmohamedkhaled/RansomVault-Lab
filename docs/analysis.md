# Comparative Analysis: RansomVault vs. a C Ransomware Sample

This document compares RansomVault against a real-world ransomware sample
written in C using OpenSSL. The goal is to show what genuine malware does,
where it is cryptographically weak, and how an educational tool differs in
**intent, safety, and crypto quality**.

> **Note:** The sample C program is **functional destructive ransomware**.
> It deletes the victim's files, demands payment, and recurses across `/home/`.
> It is discussed here only for analysis — it is not included in this repo.
>
> **About the evidence:** because the sample's source is not in this
> repository, the quoted lines and descriptions of its behavior below cannot
> be checked from here. Statements about RansomVault can be checked against the
> code in `src/` and the tests in `tests/`.

---

## 1. At a glance

| | C sample | RansomVault |
|---|---|---|
| Purpose | **Actual malware** (extortion) | **Educational simulation** |
| Language | C + OpenSSL EVP | Python 3 + `cryptography` |
| Cipher | AES-256-**CBC** | AES-256-**GCM** |
| Integrity | none | authenticated (GCM tag) |
| Key | hardcoded string in binary | random per file (hybrid), random per run (key file), or from a password |
| IV / nonce | hardcoded, reused on every file | fresh random per file |
| Key wrapping | none | RSA-4096 / OAEP (hybrid) |
| Target | `/home/` (all users) | one user-chosen folder |
| Originals | **destroyed** (`remove`) | **kept** |
| Ransom note | demands Bitcoin + email | labeled simulation, no payment |
| Recoverable by victim | only by paying | yes, with the locally kept key (or because the originals are kept) |

---

## 2. Cryptographic differences

### Cipher mode: CBC vs. GCM
The C sample uses AES-256-CBC. CBC is **unauthenticated** — an attacker can
flip bits in the ciphertext and the decryption won't notice, and CBC is
vulnerable to padding-oracle attacks if ciphertexts are exposed with an error
oracle.

RansomVault uses AES-256-**GCM**, which is *authenticated encryption*: any
tampering, truncation, or wrong key is detected and the file is rejected rather
than silently producing garbage.

### The IV-reuse flaw (the sample's biggest crypto bug)
The sample declares the IV as a fixed literal and reuses it for **every file**:

```c
unsigned char iv[] = "1234567890123456";   // used for ALL files
```

With CBC, reusing a key+IV pair means identical plaintext prefixes produce
**identical ciphertext prefixes** across files. This leaks structure (file
headers, common document prologues) and is the textbook reason ECB and
static-IV CBC are forbidden in practice.

RansomVault generates a **fresh random nonce per file** (`os.urandom(12)`),
which is mandatory for GCM and eliminates this class of leakage.

### Hardcoded vs. random keys
The sample embeds the 256-bit key as a literal string in the binary:

```c
unsigned char key[] = "12345678901234561234567890123456";
```

Anyone who obtains the binary can recover the key in seconds with `strings`.
A single extraction decrypts **every** file the sample ever encrypted.

RansomVault never hardcodes keys: they come from `os.urandom` or, in password
mode, from scrypt. In hybrid mode it generates a **fresh AES key per file**,
each wrapped by an RSA-4096 public key, so there is no single string in the
program to extract. (In key file mode one random key covers all files, but it
is stored in a separate file, not in the program.)

---

## 3. Key-management architecture

| | C sample | RansomVault (hybrid mode) |
|---|---|---|
| Keys per file | one global key | one random AES key per file |
| How victim recovers | extract the hardcoded string | obtain the RSA **private** key |
| Weakness | "break once, decrypt all" | needs the RSA private key |

The C sample's single hardcoded key is weak: anyone who extracts it can
decrypt everything. The hybrid design avoids this. A random symmetric key is
generated for each file and wrapped with the attacker's public key, so only the
holder of the private key can recover the files. Ransomware commonly uses this
kind of design, although the exact ciphers differ between families; this
document does not analyze any specific family. RansomVault's hybrid mode models
the design.

---

## 4. Behavioral & intent differences (the ethics line)

The most important distinctions are not cryptographic — they are behavioral.

| Behavior | C sample | RansomVault |
|---|---|---|
| Scope | walks all of `/home/` recursively | a single user-specified folder |
| After encrypting | `remove(full_path)` deletes the original | original is **kept** |
| Ransom note | genuine extortion (Bitcoin, email, threats) | a clearly labeled simulation, no payment path |
| Keeps host usable | deliberately skips `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` so the victim can still operate/pay | n/a — not applicable to a simulation |
| Self-recovery for victim | impossible without paying | always possible (key generated locally) |

The sample's deliberate skip of `/etc/passwd`, `/etc/shadow`, and
`/etc/sudoers` is a tell-tale of real ransomware design: the attacker wants the
machine to **stay bootable and reachable** so the victim can pay. A broken host
cannot send Bitcoin. This is an operational/financial consideration, not a
technical one — and it is entirely absent from a teaching tool.

---

## 5. Code-quality observations

- **No error checking.** The sample never validates `fopen` or `malloc` returns;
  a failure crashes or corrupts output silently. RansomVault uses `with` blocks,
  and the CLI reports each file that fails instead of stopping.
- **Unsafe string math.** `last_four = &ent->d_name[len-4]` has no guard for
  names shorter than 4 characters → undefined behavior. Python's slicing is
  bounds-safe.
- **Note placement bug.** The sample writes its note to
  `<start_path>RANSOMEWARE_INFO` at each recursion level, overwriting a real
  file of that name and not targeting per-folder output cleanly.
- **Hidden files skipped.** `ent->d_name[0] != '.'` leaves dotfiles alone — an
  operational quirk, not a safety feature.
- **Manual memory management.** Every path needs `malloc`/`free`; one missed
  `free` leaks. Python handles this automatically.

---

## 6. Takeaways

1. **The educational tool has stronger cryptography than the real sample.**
   Random keys, per-file nonces, authenticated encryption, and a realistic
   hybrid key scheme — vs. a static key, reused IV, and unauthenticated CBC.
2. **Real ransomware optimizes for operations, not crypto perfection.**
   This sample uses a hardcoded key and a reused IV. Mistakes like these
   are a weakness that defenders can exploit, for example by pulling the key
   out of the binary.
3. **The line between "tool" and "malware" is behavior, not crypto.**
   The cipher (AES) is the same in both. What separates a simulation from
   ransomware is **destruction of originals, extortion, and wide propagation**.
   RansomVault deliberately leaves all of these out.

In short: cryptographically, RansomVault is the more *correct* implementation;
behaviorally, it is deliberately the *safer* one.
