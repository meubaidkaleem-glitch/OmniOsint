"""Optical character recognition with the Tesseract the user installed.

OmniOSINT never installs Tesseract. When it is not found, OCR is reported as
"Not installed" and images are read without it. Tesseract gets the image on
standard input, a minimal environment and a timeout; its text is a machine
reading that can be wrong, and is marked as such.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from dataclasses import dataclass

from omniosint.core.config import FileSettings

NOT_INSTALLED = (
    "Not installed — Tesseract OCR was not found. Install it yourself (it is open source) "
    "and put it on the PATH, or set files.tesseract_path; OmniOSINT does not install it."
)
MAX_OUTPUT = 4 * 1024 * 1024
_KEPT = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TESSDATA_PREFIX")


@dataclass(frozen=True, slots=True)
class OcrResult:
    status: str  # done, not_installed, failed, skipped
    text: str = ""
    message: str | None = None
    languages: str | None = None


def find_tesseract(configured: str | None) -> str | None:
    if configured:
        return configured if os.path.isfile(configured) else None
    return shutil.which("tesseract")


def ocr_status(settings: FileSettings) -> tuple[bool, str]:
    """``(available, message)`` for the integrations page and the interface."""
    path = find_tesseract(settings.tesseract_path)
    if path is None:
        return False, NOT_INSTALLED
    return True, f"Available — {path}"


def _run(path: str, content: bytes, settings: FileSettings) -> OcrResult:
    env = {key: value for key, value in os.environ.items() if key.upper() in _KEPT}
    try:
        finished = subprocess.run(  # noqa: S603 - fixed arguments, the user's own tool
            [path, "stdin", "stdout", "-l", settings.ocr_languages],
            input=content,
            capture_output=True,
            timeout=settings.ocr_timeout_seconds,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return OcrResult(
            "failed",
            message=f"Text recognition took longer than {settings.ocr_timeout_seconds:g} "
            "seconds and was stopped.",
        )
    except OSError as error:
        return OcrResult("failed", message=f"Tesseract could not be started: {error.strerror}")
    if finished.returncode != 0:
        detail = finished.stderr.decode("utf-8", "replace").strip().splitlines()
        reason = detail[-1][:300] if detail else f"exit status {finished.returncode}"
        return OcrResult("failed", message=f"Tesseract could not read the image: {reason}")
    text = finished.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
    text = "\n".join(line.rstrip() for line in text.splitlines() if line.strip())
    return OcrResult("done", text=text, languages=settings.ocr_languages)


async def recognise(content: bytes, settings: FileSettings) -> OcrResult:
    path = find_tesseract(settings.tesseract_path)
    if path is None:
        return OcrResult("not_installed", message=NOT_INSTALLED)
    return await asyncio.to_thread(_run, path, content, settings)
