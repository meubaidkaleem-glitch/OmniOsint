"""Readers for the images and documents analysts submit (Phase 9).

These functions run only inside the parsing worker (``files.worker``), a
separate process with time and memory limits (ADR-044). They read metadata and
text; nothing in a file is executed, rendered, followed or fetched: macros and
scripts are reported as present, links are listed, attachments are hashed but
not opened.

Each reader returns plain data (``ParsedFile.as_dict``) that the service turns
into evidence. What a file says about itself (an author, a date, a camera, a
location) is the file's own statement, which anyone can edit: it is kept as
such, never as an identification.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import warnings
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser
from typing import Any

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

MAX_FIELD = 500
MAX_LINKS = 1000
MAX_ATTACHMENTS = 100
MAX_ZIP_ENTRIES = 5000
MAX_ZIP_TOTAL = 300 * 1024 * 1024
MAX_ZIP_PART = 50 * 1024 * 1024
MAX_ZIP_RATIO = 200
MAX_EMAIL_PARTS = 300
MAX_PDF_ANNOTATIONS = 5000


class Refused(Exception):
    """The file is not read, for the reason given (shown to the analyst)."""


@dataclass(frozen=True, slots=True)
class Limits:
    max_image_pixels: int = 60_000_000
    max_pdf_pages: int = 500
    max_text_chars: int = 500_000


@dataclass(slots=True)
class ParsedFile:
    kind: str  # image, pdf, office, email, html, text
    format: str
    media_type: str
    metadata: dict[str, Any] = field(default_factory=dict)
    text: str = ""
    text_truncated: bool = False
    image: dict[str, Any] | None = None
    links: list[str] = field(default_factory=list)
    attachments: list[dict[str, Any]] = field(default_factory=list)
    flags: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------- helpers
def clean(value: Any, limit: int = MAX_FIELD) -> str | None:
    """A printable, trimmed string, or ``None``."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        if isinstance(value, int | float) and not isinstance(value, bool):
            return str(value)
        return None
    text = "".join(char if char.isprintable() or char in "\t" else " " for char in value)
    text = " ".join(text.split())
    return text[:limit] or None


class _Text:
    """Accumulates text up to a limit."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.parts: list[str] = []
        self.size = 0
        self.truncated = False

    @property
    def full(self) -> bool:
        return self.size >= self.limit

    def add(self, text: str) -> None:
        if not text or self.full:
            if text and self.full:
                self.truncated = True
            return
        room = self.limit - self.size
        if len(text) > room:
            text = text[:room]
            self.truncated = True
        self.parts.append(text)
        self.size += len(text)

    def value(self) -> str:
        return "".join(self.parts)


def decode_text(content: bytes) -> tuple[str, str | None]:
    """Text in its encoding (UTF-8 or UTF-16 with a byte order mark, else
    UTF-8, else Latin-1 with a warning)."""
    if content.startswith(b"\xef\xbb\xbf"):
        return content[3:].decode("utf-8", "replace"), None
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        return content.decode("utf-16", "replace"), None
    try:
        return content.decode("utf-8"), None
    except UnicodeDecodeError:
        return content.decode("latin-1"), "The text is not UTF-8; it was read as Latin-1."


# ---------------------------------------------------------------- detection
_EXECUTABLE = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa", b"\xcf\xfa\xed\xfe")
_IMAGES = (
    (b"\x89PNG\r\n\x1a\n", "PNG image", "image/png"),
    (b"\xff\xd8\xff", "JPEG image", "image/jpeg"),
    (b"GIF87a", "GIF image", "image/gif"),
    (b"GIF89a", "GIF image", "image/gif"),
    (b"BM", "BMP image", "image/bmp"),
    (b"II*\x00", "TIFF image", "image/tiff"),
    (b"MM\x00*", "TIFF image", "image/tiff"),
)
_EMAIL_HEADERS = re.compile(
    rb"^(?:Received|Return-Path|From|To|Subject|Date|Message-ID|MIME-Version|Delivered-To|"
    rb"X-[A-Za-z0-9-]+|DKIM-Signature|Authentication-Results|Reply-To|Cc|Content-Type):[ \t]",
    re.IGNORECASE,
)


def detect(content: bytes) -> tuple[str, str, str]:
    """``(kind, format, media type)`` from the content (never the file name).
    Raises ``Refused`` for content that is not read."""
    head = content[:4096]
    if not content:
        raise Refused("The file is empty.")
    if head.startswith(_EXECUTABLE) or head.startswith(b"#!"):
        raise Refused("Executable content is never parsed or run.")
    for signature, name, media in _IMAGES:
        if head.startswith(signature):
            return "image", name, media
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image", "WebP image", "image/webp"
    if head[4:12] in (b"ftypheic", b"ftypheix", b"ftypmif1", b"ftypavif"):
        raise Refused("HEIF and AVIF images are not read in this version.")
    if head.startswith(b"%PDF-"):
        return "pdf", "PDF document", "application/pdf"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        raise Refused(
            "Legacy Microsoft Office files (.doc, .xls, .ppt, .msg) are not read in this "
            "version; save them in the current format (.docx, .xlsx, .pptx) first."
        )
    if head.startswith(b"{\\rtf"):
        raise Refused("RTF documents are not read in this version.")
    if head.startswith(b"PK\x03\x04"):
        return _zip_kind(content)
    if b"\x00" in head and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise Refused("Unrecognised binary content is not parsed.")
    lines = head.lstrip().splitlines()[:8]
    if sum(1 for line in lines if _EMAIL_HEADERS.match(line)) >= 2:
        return "email", "Email message", "message/rfc822"
    lowered = head.lstrip().lower()
    if lowered.startswith((b"<!doctype html", b"<html")) or b"<html" in lowered[:512]:
        return "html", "HTML page", "text/html"
    if lowered.startswith(b"<svg") or (lowered.startswith(b"<?xml") and b"<svg" in lowered):
        return "svg", "SVG image", "image/svg+xml"
    return "text", "Text document", "text/plain"


def _open_zip(content: bytes) -> zipfile.ZipFile:
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except (zipfile.BadZipFile, ValueError) as error:
        raise Refused("The file is not a readable ZIP container.") from error
    entries = archive.infolist()
    if len(entries) > MAX_ZIP_ENTRIES:
        raise Refused(f"The container has more than {MAX_ZIP_ENTRIES} parts.")
    total = sum(item.file_size for item in entries)
    if total > MAX_ZIP_TOTAL:
        raise Refused("The container expands to more than 300 MB.")
    for item in entries:
        if item.flag_bits & 0x1:
            raise Refused("The document is encrypted (password protected) and cannot be read.")
        if item.file_size > 1024 * 1024 and item.file_size > MAX_ZIP_RATIO * max(
            item.compress_size, 1
        ):
            raise Refused("A part of the container is compressed suspiciously well (a ZIP bomb).")
    return archive


def _zip_kind(content: bytes) -> tuple[str, str, str]:
    names = set(_open_zip(content).namelist())
    if "word/document.xml" in names:
        return (
            "office",
            "Word document",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
    if "xl/workbook.xml" in names:
        return (
            "office",
            "Excel workbook",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    if "ppt/presentation.xml" in names:
        return (
            "office",
            "PowerPoint presentation",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        )
    raise Refused(
        "Archives are not unpacked. Only Office documents (.docx, .xlsx, .pptx) are read "
        "from ZIP containers."
    )


# ---------------------------------------------------------------- images
EXIF_FIELDS = (
    "Make",
    "Model",
    "Software",
    "DateTime",
    "DateTimeOriginal",
    "DateTimeDigitized",
    "OffsetTime",
    "OffsetTimeOriginal",
    "Artist",
    "Copyright",
    "ImageDescription",
    "XPComment",
    "XPAuthor",
    "UserComment",
    "LensMake",
    "LensModel",
    "BodySerialNumber",
    "LensSerialNumber",
    "CameraOwnerName",
    "ImageUniqueID",
    "Orientation",
    "ExposureTime",
    "FNumber",
    "ISOSpeedRatings",
    "FocalLength",
    "Flash",
)
_EXIF_DATE = re.compile(r"^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")


def _exif_value(value: Any) -> Any:
    if isinstance(value, bytes):
        # XP* tags are UTF-16; UserComment has an 8-byte encoding prefix.
        if value[:8] in (b"ASCII\x00\x00\x00", b"UNICODE\x00", b"\x00" * 8):
            prefix, value = value[:8], value[8:]
            if prefix == b"UNICODE\x00":
                return clean(value.decode("utf-16", "replace"))
        if len(value) > 1 and value[1:2] == b"\x00":
            return clean(value.decode("utf-16-le", "replace").rstrip("\x00"))
        return clean(value)
    if isinstance(value, tuple):
        items = [_exif_value(item) for item in value[:16]]
        return [item for item in items if item is not None] or None
    if hasattr(value, "numerator") and hasattr(value, "denominator"):
        try:
            number = float(value)
        except (ZeroDivisionError, ValueError):
            return None
        return round(number, 6) if math.isfinite(number) else None
    return clean(value)


def _rational(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    return number if math.isfinite(number) else None


def _degrees(value: Any, ref: Any) -> float | None:
    if not isinstance(value, tuple) or len(value) != 3:
        return None
    parts = [_rational(item) for item in value]
    if any(part is None for part in parts):
        return None
    degrees, minutes, seconds = (part or 0.0 for part in parts)
    result = degrees + minutes / 60 + seconds / 3600
    if isinstance(ref, bytes):
        ref = ref.decode("ascii", "replace")
    if isinstance(ref, str) and ref.strip().upper() in ("S", "W"):
        result = -result
    return round(result, 7)


def exif_date(value: Any) -> str | None:
    """An EXIF date (``2024:05:01 12:00:00``) as ISO 8601 without a zone: EXIF
    does not say which clock the camera kept."""
    match = _EXIF_DATE.match(value) if isinstance(value, str) else None
    if not match:
        return None
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        return datetime(year, month, day, hour, minute, second).isoformat()  # noqa: DTZ001
    except ValueError:
        return None


def _gps(gps: dict[int, Any]) -> dict[str, Any] | None:
    from PIL import ExifTags

    named = {ExifTags.GPSTAGS.get(key, str(key)): value for key, value in gps.items()}
    latitude = _degrees(named.get("GPSLatitude"), named.get("GPSLatitudeRef"))
    longitude = _degrees(named.get("GPSLongitude"), named.get("GPSLongitudeRef"))
    if latitude is None or longitude is None:
        return None
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return None
    if latitude == 0 and longitude == 0:
        return None  # an unset position written as zeros
    result: dict[str, Any] = {"latitude": latitude, "longitude": longitude}
    altitude = _rational(named.get("GPSAltitude"))
    if altitude is not None:
        below = named.get("GPSAltitudeRef") in (1, b"\x01")
        result["altitude_m"] = round(-altitude if below else altitude, 2)
    date, time = named.get("GPSDateStamp"), named.get("GPSTimeStamp")
    if isinstance(date, str) and isinstance(time, tuple) and len(time) == 3:
        hms = [_rational(item) for item in time]
        match = re.match(r"^(\d{4}):(\d{2}):(\d{2})$", date)
        if match and all(item is not None for item in hms):
            hour, minute, second = (int(item or 0) for item in hms)
            try:
                year, month, day = (int(part) for part in match.groups())
                stamp = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
                result["timestamp_utc"] = stamp.isoformat()
            except ValueError:
                pass
    accuracy = _rational(named.get("GPSHPositioningError"))
    if accuracy is not None:
        result["accuracy_m"] = round(accuracy, 1)
    return result


def _dct_matrix(size: int) -> list[list[float]]:
    return [
        [
            (math.sqrt(1 / size) if k == 0 else math.sqrt(2 / size))
            * math.cos(math.pi * (2 * n + 1) * k / (2 * size))
            for n in range(size)
        ]
        for k in range(size)
    ]


_DCT32 = _dct_matrix(32)


def _bits_hex(bits: list[bool]) -> str:
    value = 0
    for bit in bits:
        value = (value << 1) | int(bit)
    return f"{value:0{len(bits) // 4}x}"


def perceptual_hashes(image: Any) -> dict[str, str]:
    """Average, difference and DCT (pHash-style) hashes of 64 bits each, as hex.
    Visually similar images have hashes that differ in few bits."""
    from PIL import Image

    gray = image.convert("L")
    small = list(gray.resize((8, 8), Image.Resampling.LANCZOS).tobytes())
    mean = sum(small) / 64
    ahash = _bits_hex([pixel > mean for pixel in small])
    wide = list(gray.resize((9, 8), Image.Resampling.LANCZOS).tobytes())
    dhash = _bits_hex(
        [wide[row * 9 + col] > wide[row * 9 + col + 1] for row in range(8) for col in range(8)]
    )
    pixels = list(gray.resize((32, 32), Image.Resampling.LANCZOS).tobytes())
    rows = [pixels[index * 32 : index * 32 + 32] for index in range(32)]
    # 2-D DCT-II, keeping the 8x8 lowest frequencies.
    partial = [
        [sum(c * v for c, v in zip(_DCT32[k], row, strict=True)) for k in range(8)] for row in rows
    ]
    low = [sum(_DCT32[k][n] * partial[n][j] for n in range(32)) for k in range(8) for j in range(8)]
    median = sorted(low[1:])[31]
    phash = _bits_hex([value > median for value in low])
    return {"ahash": ahash, "dhash": dhash, "phash": phash}


_BOMB = "The image is too large to decode safely (a decompression bomb)."


def parse_image(content: bytes, limits: Limits, fmt: str, media: str) -> ParsedFile:
    from PIL import Image, ImageFile

    # Pillow's limit is a module setting: set for this read, then restored.
    previous = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = limits.max_image_pixels
    ImageFile.LOAD_TRUNCATED_IMAGES = False
    parsed = ParsedFile(kind="image", format=fmt, media_type=media)
    try:
        info = _read_image(content, limits)
    finally:
        Image.MAX_IMAGE_PIXELS = previous
    parsed.image = info
    _describe_image(parsed, info, limits)
    return parsed


def _read_image(content: bytes, limits: Limits) -> dict[str, Any]:
    from PIL import ExifTags, Image, UnidentifiedImageError

    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        try:
            image = Image.open(io.BytesIO(content))
            width, height = image.size
            if width * height > limits.max_image_pixels:
                raise Refused(
                    f"The image has {width * height:,} pixels, more than the limit of "
                    f"{limits.max_image_pixels:,}."
                )
            info: dict[str, Any] = {
                "width": width,
                "height": height,
                "mode": image.mode,
                "frames": getattr(image, "n_frames", 1),
                "decoder_format": image.format,
            }
            exif = image.getexif()
            fields: dict[str, Any] = {}
            named: dict[str, Any] = {
                ExifTags.TAGS.get(key, str(key)): value for key, value in exif.items()
            }
            try:
                sub = exif.get_ifd(ExifTags.IFD.Exif)
            except (KeyError, ValueError, TypeError):
                sub = {}
            named.update({ExifTags.TAGS.get(key, str(key)): value for key, value in sub.items()})
            for name in EXIF_FIELDS:
                if name in named:
                    value = _exif_value(named[name])
                    if value not in (None, [], ""):
                        fields[name] = value
            for name in ("DateTime", "DateTimeOriginal", "DateTimeDigitized"):
                if isinstance(fields.get(name), str):
                    iso = exif_date(fields[name])
                    if iso:
                        fields[f"{name}_iso"] = iso
            info["exif"] = fields
            info["exif_tag_count"] = len(named)
            try:
                gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
            except (KeyError, ValueError, TypeError):
                gps_ifd = {}
            if gps_ifd:
                gps = _gps(dict(gps_ifd))
                info["gps"] = gps
                if gps is None:
                    info["gps_unusable"] = True
            text_chunks = {
                str(key): clean(value, 2000)
                for key, value in (image.info or {}).items()
                if isinstance(value, str) and key not in ("exif", "icc_profile", "xmp")
            }
            info["embedded_text"] = {key: value for key, value in text_chunks.items() if value}
            info["icc_profile"] = bool((image.info or {}).get("icc_profile"))
            info["xmp"] = bool(
                (image.info or {}).get("xmp") or (image.info or {}).get("XML:com.adobe.xmp")
            )
            if image.format == "JPEG":
                image.draft("L", (256, 256))
            image.seek(0)
            image.load()
            info["hashes"] = perceptual_hashes(image)
        except (Image.DecompressionBombError, Image.DecompressionBombWarning) as error:
            raise Refused(_BOMB) from error
        except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as error:
            raise Refused(f"The image could not be read: {clean(str(error), 200)}") from error
    return info


def _describe_image(parsed: ParsedFile, info: dict[str, Any], limits: Limits) -> None:
    if info.pop("gps_unusable", False):
        parsed.warnings.append("The image has GPS fields, but no usable position.")
    exif_fields = info.get("exif") or {}
    for key, label in (
        ("Make", "camera_make"),
        ("Model", "camera_model"),
        ("Software", "software"),
        ("Artist", "artist"),
        ("Copyright", "copyright"),
        ("ImageDescription", "description"),
        ("DateTimeOriginal_iso", "taken"),
    ):
        if exif_fields.get(key):
            parsed.metadata[label] = exif_fields[key]
    descriptions = [value for value in (info.get("embedded_text") or {}).values() if value]
    parsed.text = "\n".join(descriptions)[: limits.max_text_chars]


# ---------------------------------------------------------------- PDF
def _pdf_date(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    return clean(value, 64)


def parse_pdf(content: bytes, limits: Limits) -> ParsedFile:
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    parsed = ParsedFile(kind="pdf", format="PDF document", media_type="application/pdf")
    try:
        reader = PdfReader(io.BytesIO(content), strict=False)
        encrypted = reader.is_encrypted
        readable = True
        if encrypted:
            try:
                readable = bool(reader.decrypt(""))
            except Exception:  # pypdf raises many types for odd encryption
                readable = False
        parsed.flags["encrypted"] = encrypted
        if not readable:
            parsed.warnings.append(
                "The PDF is encrypted with a password; its text and most metadata cannot be "
                "read. No attempt is made to guess the password."
            )
            return parsed
        info: Any = reader.metadata or {}
        for key, label in (
            ("/Title", "title"),
            ("/Author", "author"),
            ("/Subject", "subject"),
            ("/Keywords", "keywords"),
            ("/Creator", "creator"),
            ("/Producer", "producer"),
        ):
            value = clean(info.get(key))
            if value:
                parsed.metadata[label] = value
        for attribute, label in (("creation_date", "created"), ("modification_date", "modified")):
            try:
                value = _pdf_date(getattr(info, attribute, None))
            except (ValueError, TypeError):
                value = clean(info.get("/CreationDate" if label == "created" else "/ModDate"))
            if value:
                parsed.metadata[label] = value
        pages = reader.pages
        count = len(pages)
        parsed.metadata["pages"] = count
        parsed.metadata["pdf_version"] = clean(reader.pdf_header, 16)
        root = reader.trailer.get("/Root")
        root = root.get_object() if root is not None else {}
        names = root.get("/Names") if hasattr(root, "get") else None
        names = names.get_object() if names is not None else {}
        parsed.flags["javascript"] = bool(
            (hasattr(names, "get") and names.get("/JavaScript") is not None)
            or (hasattr(root, "get") and root.get("/OpenAction") is not None and b"/JS" in content)
        )
        parsed.flags["forms"] = bool(hasattr(root, "get") and root.get("/AcroForm") is not None)
        try:
            attachments = list(reader.attachments.keys())
        except Exception:
            attachments = []
        parsed.attachments = [
            {"name": clean(name, 200), "opened": False} for name in attachments[:MAX_ATTACHMENTS]
        ]
        text = _Text(limits.max_text_chars)
        annotations = 0
        for index, page in enumerate(pages):
            if index >= limits.max_pdf_pages:
                parsed.warnings.append(
                    f"Only the first {limits.max_pdf_pages} of {count} pages were read."
                )
                text.truncated = True
                break
            if not text.full:
                try:
                    text.add((page.extract_text() or "") + "\n")
                except Exception:  # one bad page does not stop the rest
                    parsed.warnings.append(f"The text of page {index + 1} could not be read.")
            for annotation in page.get("/Annots") or []:
                annotations += 1
                if annotations > MAX_PDF_ANNOTATIONS or len(parsed.links) >= MAX_LINKS:
                    break
                try:
                    action = annotation.get_object().get("/A")
                    uri = action.get_object().get("/URI") if action is not None else None
                except Exception:  # noqa: S112 - a malformed annotation is skipped
                    continue
                link = clean(uri, 2048)
                if link and link not in parsed.links:
                    parsed.links.append(link)
        parsed.text, parsed.text_truncated = text.value(), text.truncated
        if count and not parsed.text.strip():
            parsed.warnings.append(
                "No text layer was found: the pages may be scanned images. Text in images "
                "is read only from image files (OCR)."
            )
    except Refused:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise Refused(f"The PDF could not be read: {clean(str(error), 200)}") from error
    return parsed


# ---------------------------------------------------------------- Office (OOXML)
_NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "r": "http://schemas.openxmlformats.org/package/2006/relationships",
}


def _xml(archive: zipfile.ZipFile, name: str) -> Any | None:
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_ZIP_PART:
        raise Refused(f"A part of the document ({name}) is larger than 50 MB.")
    with archive.open(info) as handle:
        data = handle.read(MAX_ZIP_PART + 1)
    try:
        return ElementTree.fromstring(data)
    except (DefusedXmlException, ElementTree.ParseError) as error:
        raise Refused(f"A part of the document ({name}) is not valid or safe XML.") from error


def _find(root: Any, path: str) -> str | None:
    node = root.find(path, _NS) if root is not None else None
    return clean(node.text) if node is not None and node.text else None


def _paragraph_text(root: Any, paragraph: str, run: str) -> list[str]:
    lines = []
    for node in root.iter(paragraph):
        parts = [item.text or "" for item in node.iter(run)]
        line = "".join(parts).strip()
        if line:
            lines.append(line)
    return lines


def parse_office(content: bytes, limits: Limits, fmt: str, media: str) -> ParsedFile:
    archive = _open_zip(content)
    names = archive.namelist()
    parsed = ParsedFile(kind="office", format=fmt, media_type=media)
    core = _xml(archive, "docProps/core.xml")
    for path, label in (
        ("dc:title", "title"),
        ("dc:subject", "subject"),
        ("dc:creator", "author"),
        ("cp:keywords", "keywords"),
        ("dc:description", "description"),
        ("cp:lastModifiedBy", "last_modified_by"),
        ("cp:revision", "revision"),
        ("cp:category", "category"),
        ("dcterms:created", "created"),
        ("dcterms:modified", "modified"),
        ("cp:lastPrinted", "last_printed"),
    ):
        value = _find(core, path)
        if value:
            parsed.metadata[label] = value
    app = _xml(archive, "docProps/app.xml")
    for path, label in (
        ("ep:Application", "application"),
        ("ep:AppVersion", "application_version"),
        ("ep:Company", "company"),
        ("ep:Manager", "manager"),
        ("ep:Template", "template"),
        ("ep:Pages", "pages"),
        ("ep:Words", "words"),
        ("ep:Slides", "slides"),
        ("ep:TotalTime", "editing_minutes"),
    ):
        value = _find(app, path)
        if value:
            parsed.metadata[label] = value
    text = _Text(limits.max_text_chars)
    w = f"{{{_NS['w']}}}"
    a = f"{{{_NS['a']}}}"
    if fmt == "Word document":
        extra = r"word/(header|footer|footnotes|endnotes)\d*\.xml"
        parts = ["word/document.xml", *sorted(n for n in names if re.fullmatch(extra, n))]
        authors: set[str] = set()
        for part in parts:
            root = _xml(archive, part)
            if root is None:
                continue
            for line in _paragraph_text(root, f"{w}p", f"{w}t"):
                text.add(line + "\n")
            for tag in ("ins", "del"):
                for node in root.iter(f"{w}{tag}"):
                    author = clean(node.get(f"{w}author"), 200)
                    if author:
                        authors.add(author)
        comments = _xml(archive, "word/comments.xml")
        if comments is not None:
            items = list(comments.iter(f"{w}comment"))
            parsed.metadata["comments"] = len(items)
            for node in items:
                author = clean(node.get(f"{w}author"), 200)
                if author:
                    authors.add(author)
                for line in _paragraph_text(node, f"{w}p", f"{w}t"):
                    text.add("[comment] " + line + "\n")
        if authors:
            parsed.metadata["revision_and_comment_authors"] = sorted(authors)[:50]
    elif fmt == "Excel workbook":
        workbook = _xml(archive, "xl/workbook.xml")
        s = f"{{{_NS['s']}}}"
        if workbook is not None:
            sheets = [clean(node.get("name"), 200) for node in workbook.iter(f"{s}sheet")]
            parsed.metadata["sheets"] = [name for name in sheets if name][:200]
        strings = _xml(archive, "xl/sharedStrings.xml")
        if strings is not None:
            for item in strings.iter(f"{s}si"):
                value = "".join(node.text or "" for node in item.iter(f"{s}t")).strip()
                if value:
                    text.add(value + "\n")
        parsed.warnings.append(
            "Only text cells are read from a workbook; numbers and formulas are not."
        )
    else:
        slides = sorted(
            (name for name in names if re.fullmatch(r"ppt/slides/slide\d+\.xml", name)),
            key=lambda name: int(re.sub(r"\D", "", name.rsplit("/", 1)[1]) or 0),
        )
        parsed.metadata["slide_parts"] = len(slides)
        notes = r"ppt/notesSlides/notesSlide\d+\.xml"
        for name in slides + sorted(n for n in names if re.fullmatch(notes, n)):
            root = _xml(archive, name)
            if root is not None:
                for line in _paragraph_text(root, f"{a}p", f"{a}t"):
                    text.add(line + "\n")
    rels = f"{{{_NS['r']}}}"
    for name in names:
        if not name.endswith(".rels") or len(parsed.links) >= MAX_LINKS:
            continue
        root = _xml(archive, name)
        if root is None:
            continue
        for node in root.iter(f"{rels}Relationship"):
            if node.get("TargetMode") == "External":
                target = clean(node.get("Target"), 2048)
                if target and target not in parsed.links:
                    parsed.links.append(target)
    parsed.flags["macros"] = any(name.lower().endswith("vbaproject.bin") for name in names)
    parsed.flags["embedded_objects"] = sum(
        1 for name in names if "/embeddings/" in name or "/oleObject" in name
    )
    parsed.flags["external_links"] = len(parsed.links)
    parsed.text, parsed.text_truncated = text.value(), text.truncated
    return parsed


# ---------------------------------------------------------------- email
EMAIL_HEADERS = (
    "From",
    "Sender",
    "Reply-To",
    "Return-Path",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "X-Mailer",
    "User-Agent",
    "X-Originating-IP",
    "Authentication-Results",
    "Received-SPF",
)


_META_NAMES = ("author", "generator", "description", "keywords", "og:title", "og:site_name")


class _HtmlText(HTMLParser):
    """Visible text, title, meta tags and links of an HTML page."""

    def __init__(self, limit: int) -> None:
        super().__init__(convert_charrefs=True)
        self.text = _Text(limit)
        self.skip = 0
        self.title: list[str] = []
        self.in_title = False
        self.meta: dict[str, str] = {}
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        if tag in ("script", "style", "noscript", "template"):
            self.skip += 1
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            name = (values.get("name") or values.get("property") or "").lower()
            if name in _META_NAMES:
                value = clean(values.get("content"))
                if value:
                    self.meta[name] = value
        elif tag in ("a", "link", "area") and values.get("href"):
            link = clean(values["href"], 2048)
            if (
                link
                and link.startswith(("http://", "https://"))
                and link not in self.links
                and len(self.links) < MAX_LINKS
            ):
                self.links.append(link)
        if tag in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"):
            self.text.add("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript", "template") and self.skip:
            self.skip -= 1
        elif tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title.append(data)
        elif not self.skip:
            self.text.add(data)


def _html(text: str, limit: int) -> _HtmlText:
    reader = _HtmlText(limit)
    try:
        reader.feed(text)
        reader.close()
    except (AssertionError, ValueError):
        pass  # what was read so far is kept
    return reader


def parse_email(content: bytes, limits: Limits) -> ParsedFile:
    parsed = ParsedFile(kind="email", format="Email message", media_type="message/rfc822")
    message = BytesParser(policy=policy.default).parsebytes(content)
    assert isinstance(message, EmailMessage)
    for name in EMAIL_HEADERS:
        values = message.get_all(name) or []
        cleaned = [clean(str(value), 1000) for value in values[:20]]
        cleaned = [value for value in cleaned if value]
        if cleaned:
            parsed.metadata[name.lower().replace("-", "_")] = (
                cleaned[0] if len(cleaned) == 1 else cleaned
            )
    received = [clean(str(value), 1000) for value in (message.get_all("Received") or [])[:50]]
    parsed.metadata["received"] = [value for value in received if value]
    text = _Text(limits.max_text_chars)
    parts = 0
    for part in message.walk():
        parts += 1
        if parts > MAX_EMAIL_PARTS:
            parsed.warnings.append(f"Only the first {MAX_EMAIL_PARTS} parts were read.")
            break
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        payload = part.get_payload(decode=True)
        payload = payload if isinstance(payload, bytes) else b""
        if disposition == "attachment" or filename:
            if len(parsed.attachments) < MAX_ATTACHMENTS:
                parsed.attachments.append(
                    {
                        "name": clean(filename, 200),
                        "content_type": part.get_content_type(),
                        "size": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "opened": False,
                    }
                )
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            body = payload.decode(charset, "replace")
        except LookupError:
            body = payload.decode("utf-8", "replace")
        if part.get_content_type() == "text/plain":
            text.add(body + "\n")
        elif part.get_content_type() == "text/html":
            reader = _html(body, limits.max_text_chars)
            text.add(reader.text.value() + "\n")
            for link in reader.links:
                if link not in parsed.links and len(parsed.links) < MAX_LINKS:
                    parsed.links.append(link)
    parsed.text, parsed.text_truncated = text.value(), text.truncated
    parsed.warnings.append(
        "Header fields are what the message says about itself; apart from the Received "
        "lines added by servers on the way, any of them can be forged."
    )
    return parsed


# ---------------------------------------------------------------- text, HTML, SVG
def parse_text(content: bytes, limits: Limits, kind: str, fmt: str, media: str) -> ParsedFile:
    parsed = ParsedFile(kind=kind, format=fmt, media_type=media)
    decoded, warning = decode_text(content)
    if warning:
        parsed.warnings.append(warning)
    if kind == "html":
        reader = _html(decoded, limits.max_text_chars)
        title = clean("".join(reader.title))
        if title:
            parsed.metadata["title"] = title
        parsed.metadata.update(reader.meta)
        parsed.links = reader.links
        parsed.text, parsed.text_truncated = reader.text.value(), reader.text.truncated
        parsed.flags["scripts_ignored"] = "<script" in decoded.lower()
        return parsed
    if kind == "svg":
        try:
            root = ElementTree.fromstring(content)
        except (DefusedXmlException, ElementTree.ParseError) as error:
            raise Refused("The SVG image is not valid or safe XML.") from error
        text = _Text(limits.max_text_chars)
        for node in root.iter():
            tag = node.tag.rsplit("}", 1)[-1] if isinstance(node.tag, str) else ""
            if tag in ("title", "desc", "text", "tspan") and node.text:
                text.add(node.text.strip() + "\n")
            for key, value in node.attrib.items():
                if (
                    key.endswith("href")
                    and value.startswith(("http://", "https://"))
                    and value not in parsed.links
                    and len(parsed.links) < MAX_LINKS
                ):
                    parsed.links.append(value[:2048])
            if tag == "script":
                parsed.flags["scripts_ignored"] = True
        parsed.text, parsed.text_truncated = text.value(), text.truncated
        return parsed
    parsed.text = decoded[: limits.max_text_chars]
    parsed.text_truncated = len(decoded) > limits.max_text_chars
    trailing = 1 if decoded and not decoded.endswith("\n") else 0
    parsed.metadata["lines"] = decoded.count("\n") + trailing
    return parsed


# ---------------------------------------------------------------- entry point
def parse(content: bytes, limits: Limits) -> ParsedFile:
    """Read ``content``. Raises ``Refused`` with the reason a file is not read."""
    kind, fmt, media = detect(content)
    if kind == "image":
        return parse_image(content, limits, fmt, media)
    if kind == "pdf":
        return parse_pdf(content, limits)
    if kind == "office":
        return parse_office(content, limits, fmt, media)
    if kind == "email":
        return parse_email(content, limits)
    return parse_text(content, limits, kind, fmt, media)
