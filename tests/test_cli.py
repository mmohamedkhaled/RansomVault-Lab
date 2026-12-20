"""End-to-end CLI tests: keygen -> encrypt -> decrypt via the public API.

``encrypt`` keeps the original files, so each roundtrip test deletes them
before ``decrypt``. Otherwise a ``decrypt`` that did nothing would still pass.
"""

import os
import stat

import pytest

from ransomvault import constants as C
from ransomvault.cli import main

FILES = {"notes.txt": b"hello ransomvault\n", "blob.bin": bytes(range(256))}


def _seed_victim(victim_dir):
    victim_dir.mkdir(parents=True, exist_ok=True)
    for name, data in FILES.items():
        (victim_dir / name).write_bytes(data)
    return victim_dir


def _remove_originals(victim_dir):
    for name in FILES:
        (victim_dir / name).unlink()


def _assert_restored(victim_dir):
    for name, data in FILES.items():
        assert (victim_dir / name).read_bytes() == data


def test_cli_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    out = capsys.readouterr().out
    assert "ransomvault" in out


def test_keygen_creates_pair(tmp_path):
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])
    assert (keys / C.PUBKEY_NAME).is_file()
    assert (keys / C.PRIVKEY_NAME).is_file()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes only")
def test_private_key_and_keyfile_are_owner_only(tmp_path):
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])
    assert stat.S_IMODE((keys / C.PRIVKEY_NAME).stat().st_mode) == 0o600

    victim = _seed_victim(tmp_path / "victim")
    keyfile = tmp_path / "my.key"
    main(["encrypt", str(victim), "--keyfile", str(keyfile)])
    assert stat.S_IMODE(keyfile.stat().st_mode) == 0o600


def test_hybrid_encrypt_decrypt_roundtrip(tmp_path):
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])
    victim = _seed_victim(tmp_path / "victim")

    main(["encrypt", str(victim), "--pubkey", str(keys / C.PUBKEY_NAME)])
    assert (victim / "notes.txt.rvlt").is_file()
    assert (victim / "blob.bin.rvlt").is_file()
    assert (victim / C.NOTE_NAME).is_file()
    # originals are kept
    assert (victim / "notes.txt").is_file()

    _remove_originals(victim)
    main(["decrypt", str(victim), "--privkey", str(keys / C.PRIVKEY_NAME)])
    _assert_restored(victim)


def test_symmetric_keyfile_roundtrip(tmp_path):
    victim = _seed_victim(tmp_path / "victim")
    keyfile = tmp_path / C.KEYFILE_NAME

    main(["encrypt", str(victim), "--keyfile", str(keyfile)])
    assert keyfile.is_file()
    assert (victim / "notes.txt.rvlt").is_file()

    _remove_originals(victim)
    main(["decrypt", str(victim), "--keyfile", str(keyfile)])
    _assert_restored(victim)


def test_default_mode_writes_keyfile_next_to_folder(tmp_path):
    victim = _seed_victim(tmp_path / "victim")
    main(["encrypt", str(victim)])
    keyfile = tmp_path / C.KEYFILE_NAME
    assert keyfile.is_file()
    assert not (victim / C.KEYFILE_NAME).exists()

    _remove_originals(victim)
    main(["decrypt", str(victim), "--keyfile", str(keyfile)])
    _assert_restored(victim)


def test_password_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "correct horse")
    victim = _seed_victim(tmp_path / "victim")

    main(["encrypt", str(victim), "--password"])
    _remove_originals(victim)
    main(["decrypt", str(victim), "--password"])
    _assert_restored(victim)


def test_encrypt_then_decrypt_subfolders(tmp_path):
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])

    victim = _seed_victim(tmp_path / "victim")
    sub = victim / "deep" / "nested"
    sub.mkdir(parents=True)
    (sub / "deep.txt").write_bytes(b"deep file")

    main(["encrypt", str(victim), "--pubkey", str(keys / C.PUBKEY_NAME)])
    assert (sub / "deep.txt.rvlt").is_file()

    (sub / "deep.txt").unlink()
    main(["decrypt", str(victim), "--privkey", str(keys / C.PRIVKEY_NAME)])
    assert (sub / "deep.txt").read_bytes() == b"deep file"


def test_decrypt_requires_a_key_option(tmp_path):
    victim = _seed_victim(tmp_path / "victim")
    with pytest.raises(SystemExit) as exc:
        main(["decrypt", str(victim)])
    assert exc.value.code == 2  # argparse usage error


@pytest.mark.parametrize(
    "mode_args, must_contain, must_not_contain",
    [
        (["--keyfile", "KEY"], "key file", "RSA"),
        (["--password"], "password", "RSA"),
        (["--pubkey", "PUB"], "RSA PRIVATE key", "scrypt"),
    ],
)
def test_note_matches_mode(tmp_path, monkeypatch, mode_args, must_contain, must_not_contain):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])
    replacements = {"KEY": str(tmp_path / "my.key"), "PUB": str(keys / C.PUBKEY_NAME)}
    args = [replacements.get(a, a) for a in mode_args]

    victim = _seed_victim(tmp_path / "victim")
    main(["encrypt", str(victim), *args])
    note = (victim / C.NOTE_NAME).read_text()
    assert must_contain in note
    assert must_not_contain not in note


def test_note_for_existing_keyfile_names_the_keyfile(tmp_path):
    keyfile = tmp_path / "existing.key"
    keyfile.write_bytes(os.urandom(32))
    victim = _seed_victim(tmp_path / "victim")
    main(["encrypt", str(victim), "--keyfile", str(keyfile)])
    assert "existing.key" in (victim / C.NOTE_NAME).read_text()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlink support")
def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside")
    victim = _seed_victim(tmp_path / "victim")
    (victim / "link.txt").symlink_to(outside)

    main(["encrypt", str(victim), "--keyfile", str(tmp_path / "my.key")])
    assert not (victim / "link.txt.rvlt").exists()
    assert (victim / "notes.txt.rvlt").is_file()
