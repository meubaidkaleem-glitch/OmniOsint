"""Running the parsing worker (``files.worker``) from the service.

The worker gets the file on standard input, a minimal environment, an
isolated interpreter (``-I``: no user site, no environment variables, no
current directory on the import path) and a wall-clock timeout; on Linux and
macOS it also lowers its own memory and CPU limits before reading. Whatever
happens inside it, the service sees either a parsed result, a refusal with
its reason, or a failure: never an exception from a parser.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

from omniosint.core.config import FileSettings

MAX_OUTPUT = 128 * 1024 * 1024
# What the worker keeps from the environment: enough for Python to start on
# Windows and Linux, nothing that changes what it imports.
_KEPT = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL", "COMSPEC")


class ParseFailed(Exception):
    """The worker did not produce a result (timeout, crash, limit)."""


@dataclass(frozen=True, slots=True)
class WorkerAnswer:
    result: dict[str, Any] | None
    refused: str | None


def worker_command(settings: FileSettings) -> list[str]:
    options = {
        "memory_mb": settings.parse_memory_mb,
        "cpu_seconds": int(settings.parse_timeout_seconds) + 5,
        "max_image_pixels": settings.max_image_pixels,
        "max_pdf_pages": settings.max_pdf_pages,
        "max_text_chars": settings.max_text_chars,
    }
    return [sys.executable, "-I", "-B", "-m", "omniosint.files.worker", json.dumps(options)]


def _run(content: bytes, settings: FileSettings) -> WorkerAnswer:
    env = {key: value for key, value in os.environ.items() if key.upper() in _KEPT}
    try:
        finished = subprocess.run(  # noqa: S603 - fixed argument list, no shell
            worker_command(settings),
            input=content,
            capture_output=True,
            timeout=settings.parse_timeout_seconds,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ParseFailed(
            f"Reading the file took longer than {settings.parse_timeout_seconds:g} seconds "
            "and was stopped."
        ) from error
    except OSError as error:
        raise ParseFailed(f"The file reader could not be started: {error.strerror}") from error
    output = finished.stdout
    if len(output) > MAX_OUTPUT:
        raise ParseFailed("The file reader produced more output than allowed.")
    if finished.returncode != 0 or not output:
        if finished.returncode in (-9, 137, -24, 152):  # SIGKILL, SIGXCPU
            raise ParseFailed("Reading the file exceeded its memory or time limit and was stopped.")
        raise ParseFailed(
            "The file reader stopped without a result"
            + (f" (exit status {finished.returncode})." if finished.returncode else ".")
        )
    try:
        document = json.loads(output)
    except ValueError as error:
        raise ParseFailed("The file reader's answer was not readable.") from error
    if not isinstance(document, dict):
        raise ParseFailed("The file reader's answer was not readable.")
    if document.get("ok") is True and isinstance(document.get("result"), dict):
        return WorkerAnswer(result=document["result"], refused=None)
    return WorkerAnswer(result=None, refused=str(document.get("refused") or "Not read."))


async def parse_isolated(content: bytes, settings: FileSettings) -> WorkerAnswer:
    """Parse ``content`` in the worker process. Raises ``ParseFailed``."""
    return await asyncio.to_thread(_run, content, settings)
