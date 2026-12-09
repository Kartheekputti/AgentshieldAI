"""Unit tests for safe input ingestion (text, email, PDF, DOCX, TXT)."""

from __future__ import annotations

import io
import zipfile

import docx
import pytest
from pypdf import PdfWriter

from detection.ingestion import IngestionError, InputIngestor


def _make_docx_bytes(paragraphs: list[str]) -> bytes:
    buf = io.BytesIO()
    document = docx.Document()
    for p in paragraphs:
        document.add_paragraph(p)
    document.save(buf)
    return buf.getvalue()


def _make_minimal_pdf_bytes() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_ingest_text_and_email():
    ingestor = InputIngestor()
    doc = ingestor.ingest_text("Summarize Q4 metrics.", source_type="text")
    assert doc.source_type == "text"
    assert doc.char_count > 0

    email_doc = ingestor.ingest_text(
        "From: alice@company.internal\nSubject: Weekly Sync\n\nAgenda attached.",
        source_type="email",
    )
    assert email_doc.source_type == "email"
    assert email_doc.metadata["subject"] == "Weekly Sync"


def test_ingest_txt_and_docx():
    ingestor = InputIngestor()
    txt_doc = ingestor.ingest_file("notes.txt", b"Quarterly compliance review notes.")
    assert txt_doc.source_type == "txt"
    assert "Quarterly compliance" in txt_doc.sanitized_text

    docx_bytes = _make_docx_bytes(["Project Phoenix Update", "All milestones on track."])
    docx_doc = ingestor.ingest_file("report.docx", docx_bytes)
    assert docx_doc.source_type == "docx"
    assert "Project Phoenix" in docx_doc.sanitized_text


def test_reject_blocked_and_oversized_files():
    ingestor = InputIngestor(max_upload_bytes=1024)

    with pytest.raises(IngestionError) as exc_exec:
        ingestor.ingest_file("malware.exe", b"MZ...")
    assert exc_exec.value.status_code == 415

    with pytest.raises(IngestionError) as exc_macro:
        ingestor.ingest_file("payload.docm", b"PK...")
    assert exc_macro.value.status_code == 415

    with pytest.raises(IngestionError) as exc_large:
        ingestor.ingest_file("big.txt", b"A" * 2048)
    assert exc_large.value.status_code == 413


def test_reject_fake_pdf_and_macro_docx():
    ingestor = InputIngestor()

    with pytest.raises(IngestionError):
        ingestor.ingest_file("fake.pdf", b"NOT_A_PDF_HEADER")

    # Blank PDF with no extractable text should raise NO_EXTRACTABLE_TEXT (422)
    with pytest.raises(IngestionError) as exc_empty_pdf:
        ingestor.ingest_file("blank.pdf", _make_minimal_pdf_bytes())
    assert exc_empty_pdf.value.error_code == "NO_EXTRACTABLE_TEXT"

    # DOCX containing vbaProject.bin must be blocked
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("word/vbaProject.bin", b"macro-bytes")
    with pytest.raises(IngestionError) as exc_vba:
        ingestor.ingest_file("macro.docx", buf.getvalue())
    assert exc_vba.value.error_code == "MACRO_DOCX_BLOCKED"
