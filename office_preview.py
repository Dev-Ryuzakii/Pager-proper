"""Turn Office documents into PDFs so the apps can show them.

The desktop and mobile apps render PDFs (and images, and plain text) in their
secure viewers, but they cannot lay out Word, Excel or PowerPoint files. After
a master-token reveal those showed "Preview is unavailable", which people read
as "the document won't decrypt".

The Docs editor (Collabora, see infra/docs) already runs next to the API and
converts any office file to PDF at /cool/convert-to/pdf. GET
/media/download/{id}?preview=pdf uses it: an office file comes back as a PDF,
which then gets the same leak-trace watermark as any other PDF. Anything that
is not an office file, or a conversion that fails, comes back unchanged, so a
client that asks for a preview never gets less than before.

Settings: COLLABORA_URL (the editor, e.g. http://127.0.0.1:9980),
OFFICE_PREVIEW_TIMEOUT_SECONDS (default 60), OFFICE_PREVIEW_MAX_MB (default 50).
"""

import io
import logging
import os
import zipfile
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

OFFICE_EXTENSIONS = {
    ".doc", ".docx", ".docm", ".dot", ".dotx", ".rtf", ".odt", ".ott",
    ".xls", ".xlsx", ".xlsm", ".xlt", ".xltx", ".ods", ".ots",
    ".ppt", ".pptx", ".pptm", ".pps", ".ppsx", ".pot", ".potx", ".odp", ".otp",
}
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"   # .doc / .xls / .ppt
_ZIP_MAGIC = b"PK\x03\x04"                          # .docx / .xlsx / .pptx / ODF


def _zip_is_office(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            if any(n.startswith(("word/", "xl/", "ppt/")) for n in names):
                return True
            if "mimetype" in names:
                return z.read("mimetype")[:60].startswith(b"application/vnd.oasis.opendocument")
    except Exception:  # noqa: BLE001 - not a readable zip
        return False
    return False


def is_office_document(data: bytes, filename: str = "") -> bool:
    """True for Word, Excel, PowerPoint and OpenDocument files, by content first."""
    if not data or data[:5] == b"%PDF-":
        return False
    if data[:8] == _OLE_MAGIC:
        return True
    if data[:4] == _ZIP_MAGIC:
        return _zip_is_office(data)
    if data[:5] == b"{\\rtf":
        return True
    return os.path.splitext((filename or "").lower())[1] in {".rtf"}


def _editor_url() -> str:
    return os.environ.get("COLLABORA_URL", "").strip().rstrip("/")


def convert_to_pdf(data: bytes, filename: str = "document") -> Optional[bytes]:
    """PDF bytes of an office file, or None if the editor is missing or fails.

    Blocking: call it from a worker thread.
    """
    base = _editor_url()
    if not base:
        logger.info("office preview: COLLABORA_URL not set, returning the original file")
        return None
    max_bytes = int(os.environ.get("OFFICE_PREVIEW_MAX_MB", "50")) * 1024 * 1024
    if len(data) > max_bytes:
        logger.info("office preview: %d bytes is over the limit, returning the original file", len(data))
        return None
    timeout = float(os.environ.get("OFFICE_PREVIEW_TIMEOUT_SECONDS", "60"))
    # The editor picks the import filter from the extension; keep a sane one.
    name = os.path.basename(filename or "") or "document"
    if os.path.splitext(name.lower())[1] not in OFFICE_EXTENSIONS:
        name = "document.docx" if data[:4] == _ZIP_MAGIC else "document.doc"
    try:
        resp = httpx.post(f"{base}/cool/convert-to/pdf", files={"data": (name, data)}, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        logger.warning("office preview: editor unreachable: %s", exc)
        return None
    if resp.status_code != 200 or not resp.content.startswith(b"%PDF-"):
        logger.warning("office preview: conversion failed (HTTP %s)", resp.status_code)
        return None
    return resp.content


__all__ = ["is_office_document", "convert_to_pdf", "OFFICE_EXTENSIONS"]
