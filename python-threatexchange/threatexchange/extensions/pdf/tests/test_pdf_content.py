# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

import pytest

pytest.importorskip("pdfminer")

from threatexchange.content_type.text import TextContent
from threatexchange.extensions.pdf.content import PDFContent


def _pdf(path: Path, text: str = "hello pdf", prefix: bytes = b"") -> Path:
    """Write a one-page PDF. The prefix goes before the header."""
    stream = f"BT /F1 12 Tf 10 100 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R"
        b" /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    body = prefix + b"%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(body))
        body += b"%d 0 obj\n%s\nendobj\n" % (i, obj)
    xref = len(body)
    body += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    body += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    body += b"trailer\n<< /Size %d /Root 1 0 R >>\n" % (len(objects) + 1)
    body += b"startxref\n%d\n%%%%EOF\n" % xref
    path.write_bytes(body)
    return path


@pytest.mark.parametrize("name", ["a.pdf", "no_extension"])
def test_pdf(tmp_path: Path, name: str) -> None:
    path = _pdf(tmp_path / name)
    pdf = PDFContent.fromPath(path)
    assert pdf.path == path
    assert pdf.read_bytes() == path.read_bytes()
    assert type(pdf).get_name() == "pdf"
    assert pdf == PDFContent.fromPath(path)


def test_pdf_with_junk_before_header(tmp_path: Path) -> None:
    path = _pdf(tmp_path / "a.pdf", prefix=b"\r\njunk\n")
    assert PDFContent.fromPath(path).path == path
    # pdfminer reads these too
    [(_, text)] = PDFContent.extract_additional_content(str(path))
    assert text.strip() == "hello pdf"


@pytest.mark.parametrize("data", [b"", b"not a pdf", b" " * 1024 + b"%PDF-1.4\n"])
def test_pdf_rejects_other_files(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "a.pdf"
    path.write_bytes(data)
    with pytest.raises(ValueError, match="is not a PDF"):
        PDFContent.fromPath(path)


def test_pdf_needs_existing_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="is not a file"):
        PDFContent.fromPath(tmp_path / "missing.pdf")
    with pytest.raises(ValueError, match="is not a file"):
        PDFContent.fromPath(tmp_path)


def test_extract_text(tmp_path: Path) -> None:
    [(content_type, text)] = PDFContent.extract_additional_content(
        str(_pdf(tmp_path / "a.pdf"))
    )
    assert content_type is TextContent
    assert text.strip() == "hello pdf"
