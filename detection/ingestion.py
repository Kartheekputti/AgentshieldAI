"""Safe input ingestion for text, email, PDF, DOCX, and TXT inputs.

Security properties:
- Enforces file size, page count, and extracted character limits.
- Validates extensions AND magic signatures / container structure.
- Rejects executables, macro-enabled docs, and malformed payloads.
- Never executes embedded scripts, macros, or instructions inside content.
"""

from __future__ import annotations

import email
import hashlib
import io
import zipfile
from dataclasses import dataclass, field
from email import policy
from pathlib import Path
from typing import Dict, List, Optional


ALLOWED_EXTENSIONS = {".txt", ".pdf", ".docx", ".eml"}
BLOCKED_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".sh", ".js", ".vbs", ".docm", ".xlsm", ".pptm", ".zip"}


class IngestionError(Exception):
    """Structured error raised during input validation or parsing."""

    def __init__(self, message: str, status_code: int = 400, error_code: str = "INGESTION_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


@dataclass
class IngestedDocument:
    """Normalized, untrusted document payload produced by InputIngestor."""

    source_type: str  # text | email | pdf | docx | txt
    raw_text: str
    sanitized_text: str
    filename: Optional[str] = None
    content_hash: str = ""
    char_count: int = 0
    truncated: bool = False
    metadata: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


class InputIngestor:
    """Validates and safely extracts text from text, emails, PDF, DOCX, and TXT files."""

    def __init__(
        self,
        max_upload_bytes: int = 5 * 1024 * 1024,
        max_text_length: int = 100_000,
        max_pdf_pages: int = 50,
        max_docx_uncompressed_bytes: int = 20 * 1024 * 1024,
    ) -> None:
        self.max_upload_bytes = max_upload_bytes
        self.max_text_length = max_text_length
        self.max_pdf_pages = max_pdf_pages
        self.max_docx_uncompressed_bytes = max_docx_uncompressed_bytes

    def ingest_text(
        self,
        content: str,
        source_type: str = "text",
        subject: Optional[str] = None,
        sender: Optional[str] = None,
    ) -> IngestedDocument:
        """Ingest raw text or email body/headers safely."""
        if not isinstance(content, str) or not content.strip():
            raise IngestionError("Input text must be a non-empty string.", status_code=422, error_code="EMPTY_INPUT")

        warnings: List[str] = []
        metadata: Dict[str, str] = {}
        combined = content

        if source_type == "email":
            # Support both raw RFC822 emails and structured subject/sender + body
            if ("From:" in content or "Subject:" in content) and "\n\n" in content and not subject:
                parsed = self._parse_rfc822_bytes(content.encode("utf-8", errors="replace"))
                combined = parsed["text"]
                metadata.update(parsed["metadata"])
            else:
                parts = []
                if sender:
                    metadata["sender"] = sender.strip()[:256]
                    parts.append(f"From: {metadata['sender']}")
                if subject:
                    metadata["subject"] = subject.strip()[:512]
                    parts.append(f"Subject: {metadata['subject']}")
                parts.append(content)
                combined = "\n".join(parts)

        sanitized, truncated = self._normalize_text(combined)
        if truncated:
            warnings.append(f"Input text truncated to {self.max_text_length} characters.")

        return IngestedDocument(
            source_type=source_type,
            raw_text=combined[: self.max_text_length],
            sanitized_text=sanitized,
            filename=None,
            content_hash=hashlib.sha256(combined.encode("utf-8", errors="replace")).hexdigest(),
            char_count=len(sanitized),
            truncated=truncated,
            metadata=metadata,
            warnings=warnings,
        )

    def ingest_file(self, filename: str, raw_bytes: bytes) -> IngestedDocument:
        """Validate file type/size and safely extract plain text."""
        if not filename:
            raise IngestionError("Filename is required.", status_code=400, error_code="MISSING_FILENAME")

        clean_name = Path(filename).name
        ext = Path(clean_name).suffix.lower()

        if ext in BLOCKED_EXTENSIONS:
            raise IngestionError(
                f"File extension '{ext}' is blocked for security reasons.",
                status_code=415,
                error_code="BLOCKED_FILE_TYPE",
            )
        if ext not in ALLOWED_EXTENSIONS:
            raise IngestionError(
                f"Unsupported file type '{ext}'. Allowed types: {', '.join(sorted(ALLOWED_EXTENSIONS))}.",
                status_code=415,
                error_code="UNSUPPORTED_FILE_TYPE",
            )
        if not raw_bytes:
            raise IngestionError("Uploaded file is empty.", status_code=422, error_code="EMPTY_FILE")
        if len(raw_bytes) > self.max_upload_bytes:
            raise IngestionError(
                f"File exceeds maximum allowed size of {self.max_upload_bytes // (1024 * 1024)} MB.",
                status_code=413,
                error_code="FILE_TOO_LARGE",
            )

        warnings: List[str] = []
        metadata: Dict[str, str] = {"original_filename": clean_name, "size_bytes": str(len(raw_bytes))}

        if ext == ".txt":
            extracted = self._extract_txt(raw_bytes)
            source_type = "txt"
        elif ext == ".eml":
            parsed = self._parse_rfc822_bytes(raw_bytes)
            extracted = parsed["text"]
            metadata.update(parsed["metadata"])
            source_type = "email"
        elif ext == ".pdf":
            extracted, pdf_meta, pdf_warnings = self._extract_pdf(raw_bytes)
            metadata.update(pdf_meta)
            warnings.extend(pdf_warnings)
            source_type = "pdf"
        elif ext == ".docx":
            extracted, docx_warnings = self._extract_docx(raw_bytes)
            warnings.extend(docx_warnings)
            source_type = "docx"
        else:  # pragma: no cover - defensive fallback
            raise IngestionError("Unsupported file format.", status_code=415, error_code="UNSUPPORTED_FILE_TYPE")

        if not extracted.strip():
            raise IngestionError(
                "No extractable text found in the uploaded file.",
                status_code=422,
                error_code="NO_EXTRACTABLE_TEXT",
            )

        sanitized, truncated = self._normalize_text(extracted)
        if truncated:
            warnings.append(f"Extracted text truncated to {self.max_text_length} characters.")

        return IngestedDocument(
            source_type=source_type,
            raw_text=extracted[: self.max_text_length],
            sanitized_text=sanitized,
            filename=clean_name,
            content_hash=hashlib.sha256(raw_bytes).hexdigest(),
            char_count=len(sanitized),
            truncated=truncated,
            metadata=metadata,
            warnings=warnings,
        )

    def _normalize_text(self, text: str) -> tuple[str, bool]:
        # Strip null bytes while preserving zero-width/bidi characters for threat detection inspection
        cleaned = text.replace("\x00", "")
        truncated = False
        if len(cleaned) > self.max_text_length:
            cleaned = cleaned[: self.max_text_length]
            truncated = True
        return cleaned.strip(), truncated

    def _extract_txt(self, raw_bytes: bytes) -> str:
        # Reject obvious binary payloads masquerading as .txt
        if b"\x00" in raw_bytes[:4096]:
            raise IngestionError("Binary content detected in .txt upload.", status_code=415, error_code="INVALID_TXT")
        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return raw_bytes.decode("latin-1", errors="replace")

    def _parse_rfc822_bytes(self, raw_bytes: bytes) -> Dict[str, object]:
        try:
            msg = email.message_from_bytes(raw_bytes, policy=policy.default)
        except Exception as exc:
            raise IngestionError(f"Failed to parse email content: {exc}", status_code=422, error_code="EMAIL_PARSE_ERROR")

        metadata: Dict[str, str] = {}
        for header in ("From", "To", "Subject", "Reply-To"):
            val = msg.get(header)
            if val:
                metadata[header.lower()] = str(val)[:512]

        body_parts: List[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                disp = str(part.get_content_disposition() or "")
                if "attachment" in disp.lower():
                    continue
                if ctype == "text/plain":
                    try:
                        body_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True) or b""
                        body_parts.append(payload.decode("utf-8", errors="replace"))
                elif ctype == "text/html" and not body_parts:
                    try:
                        body_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True) or b""
                        body_parts.append(payload.decode("utf-8", errors="replace"))
        else:
            try:
                body_parts.append(msg.get_content())
            except Exception:
                payload = msg.get_payload(decode=True) or b""
                body_parts.append(payload.decode("utf-8", errors="replace"))

        header_lines = [f"{k.title()}: {v}" for k, v in metadata.items()]
        full_text = "\n".join(header_lines + ["", *body_parts]).strip()
        return {"text": full_text, "metadata": metadata}

    def _extract_pdf(self, raw_bytes: bytes) -> tuple[str, Dict[str, str], List[str]]:
        if not raw_bytes.lstrip()[:8].startswith(b"%PDF-"):
            raise IngestionError("Invalid PDF signature.", status_code=415, error_code="INVALID_PDF")

        try:
            from pypdf import PdfReader
        except ImportError as exc:  # pragma: no cover
            raise IngestionError(f"PDF parser unavailable: {exc}", status_code=500, error_code="PARSER_UNAVAILABLE")

        try:
            reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
            if reader.is_encrypted:
                raise IngestionError("Encrypted PDFs are not supported.", status_code=422, error_code="ENCRYPTED_PDF")

            total_pages = len(reader.pages)
            warnings: List[str] = []
            pages_to_read = min(total_pages, self.max_pdf_pages)
            if total_pages > self.max_pdf_pages:
                warnings.append(f"PDF page limit reached ({self.max_pdf_pages}/{total_pages} pages scanned).")

            chunks: List[str] = []
            for idx in range(pages_to_read):
                page_text = reader.pages[idx].extract_text() or ""
                if page_text.strip():
                    chunks.append(page_text)

            return "\n\n".join(chunks), {"pdf_pages": str(total_pages)}, warnings
        except IngestionError:
            raise
        except Exception as exc:
            raise IngestionError(f"Malformed PDF file: {exc}", status_code=422, error_code="PDF_PARSE_ERROR")

    def _extract_docx(self, raw_bytes: bytes) -> tuple[str, List[str]]:
        if not raw_bytes.startswith(b"PK"):
            raise IngestionError("Invalid DOCX archive signature.", status_code=415, error_code="INVALID_DOCX")

        # Zip-bomb & macro guard before handing off to python-docx
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                names = set(zf.namelist())
                if "word/document.xml" not in names:
                    raise IngestionError(
                        "Invalid DOCX structure: missing word/document.xml.",
                        status_code=422,
                        error_code="INVALID_DOCX",
                    )
                if any(name.lower().endswith("vbaproject.bin") for name in names):
                    raise IngestionError(
                        "Macro-enabled DOCX files are blocked for security.",
                        status_code=415,
                        error_code="MACRO_DOCX_BLOCKED",
                    )
                total_uncompressed = sum(info.file_size for info in zf.infolist())
                if total_uncompressed > self.max_docx_uncompressed_bytes:
                    raise IngestionError(
                        "DOCX uncompressed content exceeds safety limit.",
                        status_code=413,
                        error_code="DOCX_BOMB_DETECTED",
                    )
        except IngestionError:
            raise
        except zipfile.BadZipFile as exc:
            raise IngestionError(f"Corrupted DOCX file: {exc}", status_code=422, error_code="DOCX_PARSE_ERROR")

        try:
            import docx
        except ImportError as exc:  # pragma: no cover
            raise IngestionError(f"DOCX parser unavailable: {exc}", status_code=500, error_code="PARSER_UNAVAILABLE")

        try:
            document = docx.Document(io.BytesIO(raw_bytes))
            lines: List[str] = [p.text for p in document.paragraphs if p.text and p.text.strip()]
            for table in document.tables:
                for row in table.rows:
                    row_cells = [cell.text.strip() for cell in row.cells if cell.text and cell.text.strip()]
                    if row_cells:
                        lines.append(" | ".join(row_cells))
            return "\n".join(lines), []
        except Exception as exc:
            raise IngestionError(f"Failed to parse DOCX document: {exc}", status_code=422, error_code="DOCX_PARSE_ERROR")
