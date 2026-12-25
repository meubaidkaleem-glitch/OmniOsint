"""Images and documents built in memory for the file intelligence tests.

Every sample is generated here, so the tests show exactly what each file
contains: no third-party files with unknown metadata are committed.
"""

from __future__ import annotations

import io
import zipfile

from PIL import Image, ImageDraw

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _scene(width: int, height: int, *, shift: int = 0, colour: tuple[int, int, int]) -> Image.Image:
    image = Image.new("RGB", (width, height), colour)
    draw = ImageDraw.Draw(image)
    for index in range(6):
        x = (index * width) // 6 + shift
        draw.rectangle(
            (x, height // 4, x + width // 14, height - height // 5), fill=(250, 250, 240)
        )
    draw.ellipse((width // 3, height // 8, width // 2, height // 3), fill=(240, 200, 40))
    return image


def photo_with_gps(
    *,
    latitude: tuple[float, float, float] = (51.0, 30.0, 0.0),
    longitude: tuple[float, float, float] = (0.0, 7.0, 39.0),
    north: bool = True,
) -> bytes:
    """A JPEG with camera fields, a capture time and GPS coordinates
    (51.5 N, 0.1275 W by default)."""
    image = _scene(640, 480, colour=(40, 110, 190))
    exif = Image.Exif()
    exif[0x010F] = "ExampleCam"
    exif[0x0110] = "Model 7"
    exif[0x0131] = "Example Editor 2.1"
    exif[0x013B] = "A. Photographer"
    exif.get_ifd(0x8769)[0x9003] = "2024:05:01 12:30:00"
    gps = exif.get_ifd(0x8825)
    gps[1] = "N" if north else "S"
    gps[2] = latitude
    gps[3] = "W"
    gps[4] = longitude
    gps[29] = "2024:05:01"
    gps[7] = (11.0, 30.0, 0.0)
    out = io.BytesIO()
    image.save(out, "JPEG", exif=exif, quality=90)
    return out.getvalue()


def similar_copy() -> bytes:
    """The same scene, resized and saved as a PNG without metadata: a different
    file whose perceptual hashes are close to ``photo_with_gps``."""
    image = _scene(640, 480, colour=(40, 110, 190)).resize((400, 300))
    out = io.BytesIO()
    image.save(out, "PNG")
    return out.getvalue()


def unrelated_image() -> bytes:
    image = Image.new("RGB", (300, 300), (20, 20, 20))
    draw = ImageDraw.Draw(image)
    for row in range(0, 300, 30):
        draw.line((0, row, 300, 300 - row), fill=(230, 60, 60), width=9)
    draw.rectangle((180, 20, 290, 120), fill=(60, 230, 90))
    out = io.BytesIO()
    image.save(out, "PNG")
    return out.getvalue()


def text_image(text: str = "Contact admin@example.org") -> bytes:
    image = Image.new("RGB", (900, 140), "white")
    ImageDraw.Draw(image).text((20, 40), text, fill="black", font_size=40)
    out = io.BytesIO()
    image.save(out, "PNG")
    return out.getvalue()


def pdf(
    text: str = "Report for example.org: see 198.51.100.7", *, author: str = "A. Writer"
) -> bytes:
    """A one-page PDF with a text layer, document information and a link."""
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> /Annots [7 0 R] >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Title (Quarterly report) /Author ({author}) /Producer (Sample builder) "
        "/CreationDate (D:20240102030405Z) >>".encode(),
        b"<< /Type /Annot /Subtype /Link /Rect [72 700 300 730] "
        b"/A << /S /URI /URI (https://reports.example.net/q1) >> >>",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % number + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1))
    for offset in offsets:
        out.write(b"%010d 00000 n \n" % offset)
    out.write(
        b"trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n"
        % (len(objects) + 1, xref)
    )
    return out.getvalue()


def docx(*, macros: bool = False) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(
            "word/document.xml",
            f'<w:document xmlns:w="{W}"><w:body>'
            "<w:p><w:r><w:t>Escalate to ops@example.org about CVE-2024-3094.</w:t></w:r></w:p>"
            '<w:ins w:author="Reviewer B"><w:p><w:r><w:t>Added later.</w:t></w:r></w:p></w:ins>'
            "</w:body></w:document>",
        )
        archive.writestr(
            "docProps/core.xml",
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/'
            'metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" '
            'xmlns:dcterms="http://purl.org/dc/terms/"><dc:title>Plan</dc:title>'
            "<dc:creator>Author A</dc:creator><cp:lastModifiedBy>Editor E</cp:lastModifiedBy>"
            "<dcterms:created>2024-01-02T03:04:05Z</dcterms:created></cp:coreProperties>",
        )
        archive.writestr(
            "docProps/app.xml",
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/'
            'extended-properties"><Application>Sample Writer</Application>'
            "<Company>Example Ltd</Company></Properties>",
        )
        archive.writestr(
            "word/_rels/document.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="r1" Type="hyperlink" Target="https://intranet.example.com/plan" '
            'TargetMode="External"/></Relationships>',
        )
        if macros:
            archive.writestr("word/vbaProject.bin", b"\x00macro")
    return out.getvalue()


def email_message() -> bytes:
    return (
        b"Received: from relay.example.net (relay.example.net [203.0.113.9])\r\n"
        b"\tby mx.example.org; Mon, 1 Jan 2024 10:00:01 +0000\r\n"
        b"From: Billing Team <billing@example.com>\r\n"
        b"Reply-To: payments@example.net\r\n"
        b"To: someone@example.org\r\n"
        b"Subject: Invoice\r\n"
        b"Date: Mon, 1 Jan 2024 10:00:00 +0000\r\n"
        b"Message-ID: <abc@example.com>\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
        b"--B\r\nContent-Type: text/html\r\n\r\n"
        b'<p>Pay at <a href="https://pay.example.net/i/1">this page</a>.</p>'
        b"<script>steal()</script>\r\n"
        b"--B\r\nContent-Type: application/pdf\r\n"
        b'Content-Disposition: attachment; filename="invoice.pdf"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n"
    )


def zip_archive() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("readme.txt", "hello")
    return out.getvalue()


def zip_bomb_docx() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", b" " * (40 * 1024 * 1024))
    return out.getvalue()


def entity_expansion_docx() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaa">'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
            '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
            f'<w:document xmlns:w="{W}">&c;</w:document>',
        )
    return out.getvalue()


def external_entity_svg() -> bytes:
    return (
        b'<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        b'<svg xmlns="http://www.w3.org/2000/svg"><text>&x;</text></svg>'
    )


def decompression_bomb_png() -> bytes:
    """A small PNG that decodes to 400 million pixels."""
    out = io.BytesIO()
    Image.new("1", (20_000, 20_000)).save(out, "PNG")
    return out.getvalue()


EXECUTABLE = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff" + b"\x00" * 64
