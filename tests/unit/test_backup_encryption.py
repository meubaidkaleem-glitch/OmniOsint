"""Passphrase encryption of backup archives: round trip and every way a sealed
archive can be wrong (passphrase, alteration, truncation, reordering)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from omniosint.backup import encryption
from omniosint.backup.encryption import BackupDecryptionFailed, decrypt_file, encrypt_file
from omniosint.core.errors import ValidationFailed

PASSPHRASE = "correct horse battery staple"
FAST = 2**14


def seal(tmp_path: Path, content: bytes) -> Path:
    source = tmp_path / "plain.zip"
    source.write_bytes(content)
    target = tmp_path / "sealed.zip.enc"
    encrypt_file(source, target, PASSPHRASE, {"label": "t", "app_version": "x"}, n=FAST)
    return target


@pytest.mark.parametrize("size", [0, 1, encryption.CHUNK, encryption.CHUNK * 2 + 5])
def test_round_trip(tmp_path: Path, size: int) -> None:
    content = os.urandom(size)
    sealed = seal(tmp_path, content)
    assert encryption.is_encrypted(sealed)
    assert encryption.read_summary(sealed)["label"] == "t"
    # Only a run long enough not to occur by chance proves the content is not in clear.
    assert size < 32 or content[:64] not in sealed.read_bytes()
    out = tmp_path / "out.zip"
    assert decrypt_file(sealed, out, PASSPHRASE)["app_version"] == "x"
    assert out.read_bytes() == content


def test_wrong_passphrase_fails_and_writes_nothing(tmp_path: Path) -> None:
    sealed = seal(tmp_path, b"secret archive")
    out = tmp_path / "out.zip"
    with pytest.raises(BackupDecryptionFailed):
        decrypt_file(sealed, out, "another passphrase")
    assert not out.exists()


def test_tampering_is_detected(tmp_path: Path) -> None:
    content = os.urandom(encryption.CHUNK * 2 + 10)
    sealed = seal(tmp_path, content)
    data = bytearray(sealed.read_bytes())
    header_end = 12 + int.from_bytes(data[8:12], "big")
    block = encryption.CHUNK + 16

    def fails(variant: bytes) -> None:
        broken = tmp_path / "broken.zip.enc"
        broken.write_bytes(variant)
        with pytest.raises(BackupDecryptionFailed):
            decrypt_file(broken, tmp_path / "x.zip", PASSPHRASE)

    flipped = bytearray(data)
    flipped[header_end + 100] ^= 1
    fails(bytes(flipped))
    # The header is authenticated: changing its summary breaks every chunk.
    fails(bytes(data).replace(b'"label":"t"', b'"label":"u"'))
    # Cut at a chunk boundary: the new last chunk was not sealed as the last.
    fails(bytes(data[: header_end + block]))
    # Two chunks swapped.
    first = data[header_end : header_end + block]
    second = data[header_end + block : header_end + 2 * block]
    fails(bytes(data[:header_end] + second + first + data[header_end + 2 * block :]))
    fails(b"not a backup at all")


def test_short_passphrases_are_refused(tmp_path: Path) -> None:
    source = tmp_path / "plain.zip"
    source.write_bytes(b"x")
    with pytest.raises(ValidationFailed):
        encrypt_file(source, tmp_path / "s.enc", "short", {}, n=FAST)
