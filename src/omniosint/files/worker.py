"""The parsing worker: ``python -I -B -m omniosint.files.worker LIMITS_JSON``.

Reads one file from standard input, parses it with ``files.parsers`` and writes
one JSON document to standard output. It runs as a separate process so that a
malformed or hostile file can at worst crash or exhaust this process, which
the service stops after a timeout (ADR-044). On Linux and macOS it also lowers
its own limits before reading anything: memory, CPU time, no files written,
no child processes.
"""

from __future__ import annotations

import json
import sys
from typing import Any

MAX_INPUT = 256 * 1024 * 1024


def _limit_resources(memory_mb: int, cpu_seconds: int) -> None:
    try:
        import resource
    except ImportError:  # Windows: the parent's timeout and the parsers' limits apply
        return
    limits = (
        (resource.RLIMIT_AS, memory_mb * 1024 * 1024),
        (resource.RLIMIT_CPU, cpu_seconds),
        (resource.RLIMIT_FSIZE, 0),
        (getattr(resource, "RLIMIT_NPROC", None), 0),
        (getattr(resource, "RLIMIT_CORE", None), 0),
    )
    for which, value in limits:
        if which is None:
            continue
        try:
            _soft, hard = resource.getrlimit(which)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(which, (value, hard))
        except (ValueError, OSError):
            continue


def _emit(document: dict[str, Any]) -> None:
    sys.stdout.buffer.write(json.dumps(document, ensure_ascii=False, default=str).encode())
    sys.stdout.buffer.flush()


def main(argv: list[str]) -> int:
    options = json.loads(argv[1]) if len(argv) > 1 else {}
    _limit_resources(int(options.get("memory_mb", 1024)), int(options.get("cpu_seconds", 60)))
    from omniosint.files.parsers import Limits, Refused, parse

    content = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(content) > MAX_INPUT:
        _emit({"ok": False, "refused": "The file is too large."})
        return 0
    limits = Limits(
        max_image_pixels=int(options.get("max_image_pixels", 60_000_000)),
        max_pdf_pages=int(options.get("max_pdf_pages", 500)),
        max_text_chars=int(options.get("max_text_chars", 500_000)),
    )
    try:
        parsed = parse(content, limits)
    except Refused as error:
        _emit({"ok": False, "refused": str(error)})
        return 0
    except MemoryError:
        _emit({"ok": False, "refused": "Reading the file needed more memory than allowed."})
        return 0
    except RecursionError:
        _emit({"ok": False, "refused": "The file is nested too deeply to read safely."})
        return 0
    _emit({"ok": True, "result": parsed.as_dict()})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
