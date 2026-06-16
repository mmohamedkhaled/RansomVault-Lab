"""End-to-end CLI tests: keygen -> encrypt -> decrypt via the public API."""

from ransomvault import constants as C
from ransomvault.cli import main


def _seed_victim(victim_dir):
    victim_dir.mkdir(parents=True, exist_ok=True)
    (victim_dir / "notes.txt").write_bytes(b"hello ransomvault\n")
    (victim_dir / "blob.bin").write_bytes(bytes(range(256)))
    return victim_dir


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit:
        pass
    out = capsys.readouterr().out
    assert "ransomvault" in out


def test_keygen_creates_pair(tmp_path):
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])
    assert (keys / C.PUBKEY_NAME).is_file()
    assert (keys / C.PRIVKEY_NAME).is_file()


def test_hybrid_encrypt_decrypt_roundtrip(tmp_path):
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])

    victim = tmp_path / "victim"
    _seed_victim(victim)

    main(["encrypt", str(victim), "--pubkey", str(keys / C.PUBKEY_NAME)])
    assert (victim / "notes.txt.rvlt").is_file()
    assert (victim / "blob.bin.rvlt").is_file()
    assert (victim / C.NOTE_NAME).is_file()
    # originals are kept
    assert (victim / "notes.txt").is_file()

    main(["decrypt", str(victim), "--privkey", str(keys / C.PRIVKEY_NAME)])
    assert (victim / "notes.txt").read_bytes() == b"hello ransomvault\n"
    assert (victim / "blob.bin").read_bytes() == bytes(range(256))


def test_symmetric_keyfile_roundtrip(tmp_path):
    victim = tmp_path / "victim"
    _seed_victim(victim)

    main(["encrypt", str(victim), "--keyfile", str(tmp_path / C.KEYFILE_NAME)])
    assert (tmp_path / C.KEYFILE_NAME).is_file()
    assert (victim / "notes.txt.rvlt").is_file()

    main(["decrypt", str(victim), "--keyfile", str(tmp_path / C.KEYFILE_NAME)])
    assert (victim / "notes.txt").read_bytes() == b"hello ransomvault\n"


def test_encrypt_then_decrypt_subfolders(tmp_path):
    keys = tmp_path / "keys"
    main(["keygen", "-o", str(keys)])

    victim = tmp_path / "victim"
    sub = victim / "deep" / "nested"
    _seed_victim(victim)
    sub.mkdir(parents=True)
    (sub / "deep.txt").write_bytes(b"deep file")

    main(["encrypt", str(victim), "--pubkey", str(keys / C.PUBKEY_NAME)])
    assert (sub / "deep.txt.rvlt").is_file()

    main(["decrypt", str(victim), "--privkey", str(keys / C.PRIVKEY_NAME)])
    assert (sub / "deep.txt").read_bytes() == b"deep file"
