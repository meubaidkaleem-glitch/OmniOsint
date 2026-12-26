"""Passphrase encryption of backup archives (Phase 13, ADR-063).

An encrypted backup is the ordinary zip archive sealed in a container:

    magic "OMNIBAK1" | header length (4 bytes, big-endian) | header (JSON) | chunks

The key is derived from the passphrase with scrypt (N=2^17, r=8, p=1, a random
16-byte salt). The archive is cut into 1 MiB chunks, each sealed with
AES-256-GCM. A chunk's nonce is a random 7-byte prefix, the chunk's number (4
bytes) and a byte saying whether it is the last; the header is the associated
data of every chunk. So the header (with its non-secret summary: creation
time, version, label) cannot be altered, chunks cannot be reordered, dropped
or repeated, and a file cut short is detected, because its last chunk would not
open as a last chunk. A wrong passphrase and a damaged file both fail to open;
nothing is written from a chunk that did not authenticate.

The passphrase is never stored. Lose it and the backup cannot be opened.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from omniosint.core.errors import ValidationFailed

MAGIC = b"OMNIBAK1"
SUFFIX = ".zip.enc"
CHUNK = 1024 * 1024
_TAG = 16
_MAX_HEADER = 64 * 1024
MIN_PASSPHRASE = 12
# scrypt work factor: about 0.1 to 0.5 s and 128 MiB of memory per derivation.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1


class BackupDecryptionFailed(ValidationFailed):
    code = "backup_decryption_failed"
    default_message = "The backup could not be decrypted."


def check_passphrase(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE:
        raise ValidationFailed(
            f"A backup passphrase needs at least {MIN_PASSPHRASE} characters.",
            details=[{"field": "passphrase", "message": "Too short."}],
        )


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=256 * 1024 * 1024, dklen=32
    )


def _nonce(prefix: bytes, index: int, last: bool) -> bytes:
    return prefix + struct.pack(">I", index) + (b"\x01" if last else b"\x00")


def is_encrypted(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def _read_header(handle: BinaryIO, name: str) -> tuple[bytes, dict[str, Any]]:
    if handle.read(len(MAGIC)) != MAGIC:
        raise BackupDecryptionFailed(f"{name} is not an encrypted OmniOSINT backup.")
    raw_length = handle.read(4)
    if len(raw_length) != 4:
        raise BackupDecryptionFailed(f"{name} is damaged (no header).")
    (length,) = struct.unpack(">I", raw_length)
    if not 0 < length <= _MAX_HEADER:
        raise BackupDecryptionFailed(f"{name} is damaged (header size).")
    header_bytes = handle.read(length)
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BackupDecryptionFailed(f"{name} is damaged (header).") from exc
    if not isinstance(header, dict) or header.get("cipher") != "aes-256-gcm":
        raise BackupDecryptionFailed(f"{name} uses an unsupported encryption format.")
    return header_bytes, header


def read_summary(path: Path) -> dict[str, Any]:
    """The header's non-secret summary, readable without the passphrase. It is
    authenticated only when the archive is decrypted."""
    with path.open("rb") as handle:
        _, header = _read_header(handle, path.name)
    summary = header.get("summary")
    return summary if isinstance(summary, dict) else {}


def encrypt_file(
    source: Path,
    target: Path,
    passphrase: str,
    summary: dict[str, Any],
    *,
    n: int = SCRYPT_N,
) -> None:
    """Seal ``source`` into ``target`` (created owner-only; must not exist)."""
    check_passphrase(passphrase)
    salt = secrets.token_bytes(16)
    prefix = secrets.token_bytes(7)
    header = {
        "format": 1,
        "cipher": "aes-256-gcm",
        "kdf": {
            "name": "scrypt",
            "n": n,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "salt": base64.b64encode(salt).decode("ascii"),
        },
        "chunk_size": CHUNK,
        "nonce_prefix": base64.b64encode(prefix).decode("ascii"),
        "summary": summary,
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cipher = AESGCM(_derive(passphrase, salt, n, SCRYPT_R, SCRYPT_P))
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as out, source.open("rb") as handle:
        out.write(MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes)
        index = 0
        current = handle.read(CHUNK)
        while True:
            following = handle.read(CHUNK)
            last = not following
            out.write(cipher.encrypt(_nonce(prefix, index, last), current, header_bytes))
            if last:
                break
            index += 1
            current = following


def decrypt_file(source: Path, target: Path, passphrase: str) -> dict[str, Any]:
    """Open ``source`` into ``target`` (created owner-only); returns the summary.

    Raises BackupDecryptionFailed for a wrong passphrase or a damaged file; the
    partly written target is removed.
    """
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as out, source.open("rb") as handle:
            header_bytes, header = _read_header(handle, source.name)
            try:
                kdf = header["kdf"]
                salt = base64.b64decode(kdf["salt"])
                prefix = base64.b64decode(header["nonce_prefix"])
                n, r, p = int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
                chunk_size = int(header["chunk_size"])
            except (KeyError, TypeError, ValueError) as exc:
                raise BackupDecryptionFailed(f"{source.name} is damaged (header).") from exc
            if kdf.get("name") != "scrypt" or len(prefix) != 7 or not 0 < chunk_size <= 2**26:
                raise BackupDecryptionFailed(f"{source.name} uses unsupported parameters.")
            if not (2**14 <= n <= 2**20 and 1 <= r <= 32 and 1 <= p <= 16):
                raise BackupDecryptionFailed(f"{source.name} uses unsupported parameters.")
            cipher = AESGCM(_derive(passphrase, salt, n, r, p))
            block = chunk_size + _TAG
            index = 0
            current = handle.read(block)
            while True:
                following = handle.read(block)
                last = not following
                try:
                    out.write(cipher.decrypt(_nonce(prefix, index, last), current, header_bytes))
                except InvalidTag as exc:
                    raise BackupDecryptionFailed(
                        f"{source.name} could not be decrypted: the passphrase is wrong, or the "
                        "file was altered or cut short."
                    ) from exc
                if last:
                    break
                index += 1
                current = following
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    summary = header.get("summary")
    return summary if isinstance(summary, dict) else {}
