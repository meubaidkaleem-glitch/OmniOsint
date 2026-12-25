"""Phase 9: reading images and documents safely."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from omniosint.core.config import FileSettings
from omniosint.files import sandbox
from omniosint.files.ocr import NOT_INSTALLED, recognise
from omniosint.files.parsers import Limits, Refused, detect, parse
from omniosint.files.sandbox import ParseFailed, parse_isolated
from omniosint.files.service import _related, hamming
from omniosint.indicators.types import EntityType
from tests import file_samples as samples
from tests.helpers import stand_in_tool

LIMITS = Limits()


# --------------------------------------------------------------------------- images
def test_a_photo_yields_its_camera_fields_time_and_stated_location() -> None:
    parsed = parse(samples.photo_with_gps(), LIMITS)
    assert parsed.kind == "image" and parsed.format == "JPEG image"
    assert parsed.metadata == {
        "camera_make": "ExampleCam",
        "camera_model": "Model 7",
        "software": "Example Editor 2.1",
        "artist": "A. Photographer",
        "taken": "2024-05-01T12:30:00",
    }
    assert parsed.image is not None
    assert (parsed.image["width"], parsed.image["height"]) == (640, 480)
    assert parsed.image["gps"] == {
        "latitude": 51.5,
        "longitude": -0.1275,
        "timestamp_utc": "2024-05-01T11:30:00+00:00",
    }
    assert set(parsed.image["hashes"]) == {"ahash", "dhash", "phash"}


def test_southern_and_zero_positions() -> None:
    south = parse(samples.photo_with_gps(north=False), LIMITS)
    assert south.image is not None and south.image["gps"]["latitude"] == -51.5
    # 0,0 is how some devices write "no position": it is not reported.
    zero = parse(
        samples.photo_with_gps(latitude=(0.0, 0.0, 0.0), longitude=(0.0, 0.0, 0.0)), LIMITS
    )
    assert zero.image is not None and zero.image["gps"] is None
    assert "no usable position" in " ".join(zero.warnings)


def test_perceptual_hashes_find_a_resized_copy_but_not_an_unrelated_image() -> None:
    def hashes(content: bytes) -> dict[str, str]:
        image = parse(content, LIMITS).image
        assert image is not None
        return dict(image["hashes"])

    original, copy, other = (
        hashes(samples.photo_with_gps()),
        hashes(samples.similar_copy()),
        hashes(samples.unrelated_image()),
    )
    assert hamming(original["phash"], copy["phash"]) <= 8
    assert hamming(original["dhash"], copy["dhash"]) <= 16
    assert hamming(original["phash"], other["phash"]) > 8


def test_decompression_bombs_and_oversized_images_are_refused() -> None:
    with pytest.raises(Refused, match=r"decompression bomb|pixels"):
        parse(samples.decompression_bomb_png(), LIMITS)
    with pytest.raises(Refused, match=r"decompression bomb|pixels"):
        parse(samples.photo_with_gps(), Limits(max_image_pixels=100_000))


# --------------------------------------------------------------------------- documents
def test_a_pdf_yields_its_information_text_and_links() -> None:
    parsed = parse(samples.pdf(), LIMITS)
    assert parsed.metadata["title"] == "Quarterly report"
    assert parsed.metadata["author"] == "A. Writer"
    assert parsed.metadata["created"].startswith("2024-01-02T03:04:05")
    assert parsed.metadata["pages"] == 1
    assert "198.51.100.7" in parsed.text
    assert parsed.links == ["https://reports.example.net/q1"]
    assert parsed.flags["javascript"] is False


def test_a_word_document_yields_properties_text_revision_authors_and_macros() -> None:
    parsed = parse(samples.docx(macros=True), LIMITS)
    assert parsed.format == "Word document"
    assert parsed.metadata["author"] == "Author A"
    assert parsed.metadata["last_modified_by"] == "Editor E"
    assert parsed.metadata["company"] == "Example Ltd"
    assert parsed.metadata["revision_and_comment_authors"] == ["Reviewer B"]
    assert "CVE-2024-3094" in parsed.text and "Added later." in parsed.text
    assert parsed.links == ["https://intranet.example.com/plan"]
    assert parsed.flags["macros"] is True


def test_an_email_yields_headers_text_links_and_attachment_hashes_without_running_scripts() -> None:
    parsed = parse(samples.email_message(), LIMITS)
    assert parsed.kind == "email"
    assert parsed.metadata["from"] == "Billing Team <billing@example.com>"
    assert parsed.metadata["reply_to"] == "payments@example.net"
    assert "steal" not in parsed.text and "Pay at" in parsed.text
    assert parsed.links == ["https://pay.example.net/i/1"]
    [attachment] = parsed.attachments
    assert attachment["name"] == "invoice.pdf" and attachment["opened"] is False
    assert len(attachment["sha256"]) == 64
    assert any("forged" in warning for warning in parsed.warnings)


def test_html_text_and_svg_are_read_as_text_only() -> None:
    html = parse(b"<html><title>T</title><script>x()</script><p>Hi</p></html>", LIMITS)
    assert html.metadata["title"] == "T" and "x()" not in html.text
    assert html.flags["scripts_ignored"] is True
    text = parse(b"line one\nline two", LIMITS)
    assert text.kind == "text" and text.metadata["lines"] == 2


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (samples.EXECUTABLE, "Executable"),
        (b"#!/bin/sh\nrm -rf /\n", "Executable"),
        (samples.zip_archive(), "Archives are not unpacked"),
        (samples.zip_bomb_docx(), "ZIP bomb"),
        (samples.entity_expansion_docx(), "not valid or safe XML"),
        (samples.external_entity_svg(), "not valid or safe XML"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100, "Legacy Microsoft Office"),
        (b"\x00\x01\x02\x03binary", "Unrecognised binary"),
        (b"", "empty"),
    ],
)
def test_unsafe_or_unsupported_content_is_refused(content: bytes, reason: str) -> None:
    with pytest.raises(Refused, match=reason):
        parse(content, LIMITS)


def test_detection_uses_content_not_the_name() -> None:
    assert detect(samples.pdf())[0] == "pdf"
    assert detect(samples.docx())[1] == "Word document"
    assert detect(samples.email_message())[0] == "email"


def test_text_is_limited() -> None:
    parsed = parse(b"word " * 10_000, Limits(max_text_chars=1000))
    assert len(parsed.text) == 1000 and parsed.text_truncated


# --------------------------------------------------------------------------- what becomes evidence
def test_related_entities_name_what_the_file_states_not_who_wrote_it() -> None:
    parsed = parse(samples.email_message(), LIMITS).as_dict()
    related, mentions = _related(parsed, str(parsed["text"]), None)
    pairs = {(item.type, item.value, item.relation) for item in related}
    assert (EntityType.EMAIL, "billing@example.com", "message_from") in pairs
    assert (EntityType.EMAIL, "payments@example.net", "message_reply_to") in pairs
    assert (EntityType.EMAIL, "someone@example.org", "message_to") in pairs
    assert (EntityType.IP_ADDRESS, "203.0.113.9", "received_from") not in pairs  # not global
    assert (EntityType.URL, "https://pay.example.net/i/1", "links_to") in pairs
    assert any(relation == "has_attachment" for _t, _v, relation in pairs)
    document = parse(samples.docx(), LIMITS).as_dict()
    related, mentions = _related(document, str(document["text"]), None)
    types = {item.type for item in related}
    # Authors and companies stay attributes: no person or organisation is created.
    assert EntityType.PERSON_REFERENCE not in types and EntityType.ORGANIZATION not in types
    assert {item["value"] for item in mentions} >= {"ops@example.org", "CVE-2024-3094"}


# --------------------------------------------------------------------------- the worker process
def test_the_worker_reads_a_file_in_its_own_process() -> None:
    answer = asyncio.run(parse_isolated(samples.pdf(), FileSettings()))
    assert answer.refused is None and answer.result is not None
    assert answer.result["metadata"]["author"] == "A. Writer"
    refused = asyncio.run(parse_isolated(samples.EXECUTABLE, FileSettings()))
    assert refused.result is None and refused.refused is not None


def test_a_worker_that_runs_too_long_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sandbox,
        "worker_command",
        lambda _settings: [sys.executable, "-c", "import time; time.sleep(30)"],
    )
    with pytest.raises(ParseFailed, match="longer than"):
        asyncio.run(parse_isolated(b"x", FileSettings(parse_timeout_seconds=0.5)))


def test_a_worker_that_crashes_gives_no_result(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sandbox, "worker_command", lambda _settings: [sys.executable, "-c", "raise SystemExit(3)"]
    )
    with pytest.raises(ParseFailed, match="without a result"):
        asyncio.run(parse_isolated(b"x", FileSettings()))


@pytest.mark.skipif(os.name == "nt", reason="resource limits are POSIX only")
def test_the_worker_lowers_its_own_limits() -> None:
    code = (
        "from omniosint.files.worker import _limit_resources; import resource; "
        "_limit_resources(300, 7); "
        "print(*(resource.getrlimit(item)[0] for item in "
        "(resource.RLIMIT_AS, resource.RLIMIT_CPU, resource.RLIMIT_FSIZE)))"
    )
    output = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    ).stdout.split()
    assert output == [str(300 * 1024 * 1024), "7", "0"]


# --------------------------------------------------------------------------- OCR
def test_ocr_is_not_installed_when_tesseract_is_missing(tmp_path: Path) -> None:
    result = asyncio.run(recognise(b"x", FileSettings(tesseract_path=str(tmp_path / "missing"))))
    assert result.status == "not_installed" and result.message == NOT_INSTALLED
    assert NOT_INSTALLED.startswith("Not installed — ")


def test_ocr_runs_the_configured_tesseract(tmp_path: Path) -> None:
    output = tmp_path / "ocr.txt"
    output.write_text("Read from the image\n\n", encoding="utf-8")
    tool = stand_in_tool(tmp_path, "tesseract", record_to=tmp_path / "calls", outputs={"": output})
    result = asyncio.run(recognise(samples.text_image(), FileSettings(tesseract_path=str(tool))))
    assert result.status == "done" and result.text == "Read from the image"
    assert (tmp_path / "calls").read_text().split() == ["stdin", "stdout", "-l", "eng"]


@pytest.mark.skipif(shutil.which("tesseract") is None, reason="Tesseract is not installed")
def test_ocr_with_the_real_tesseract() -> None:
    result = asyncio.run(recognise(samples.text_image(), FileSettings()))
    assert result.status == "done" and "admin@example.org" in result.text


def test_imagemath_is_never_used() -> None:
    # CI exempts CVE-2026-137940 (Pillow ImageMath divide and modulo) because
    # nothing here calls ImageMath; this keeps that true.
    from pathlib import Path

    source = Path(__file__).resolve().parents[2] / "src" / "omniosint"
    users = [path for path in source.rglob("*.py") if "ImageMath" in path.read_text("utf-8")]
    assert users == []
