"""office_preview: which files convert, and that failures fall back to the original."""
import io
import zipfile

import office_preview as op


def _zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


DOCX = _zip({"[Content_Types].xml": "<x/>", "word/document.xml": "<w:document/>"})
XLSX = _zip({"[Content_Types].xml": "<x/>", "xl/workbook.xml": "<workbook/>"})
ODT = _zip({"mimetype": "application/vnd.oasis.opendocument.text", "content.xml": "<x/>"})
PLAIN_ZIP = _zip({"photo.jpg": "x"})


def test_detects_office_files_by_content():
    assert op.is_office_document(DOCX, "a.docx")
    assert op.is_office_document(XLSX, "no-extension")
    assert op.is_office_document(ODT, "a.odt")
    assert op.is_office_document(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 100, "old.doc")
    assert op.is_office_document(b"{\\rtf1 hello}", "a.rtf")


def test_leaves_other_files_alone():
    assert not op.is_office_document(b"%PDF-1.7 ...", "a.pdf")
    assert not op.is_office_document(PLAIN_ZIP, "photos.zip")
    assert not op.is_office_document(b"hello world", "notes.txt")
    assert not op.is_office_document(b"", "empty.docx")


class _Resp:
    def __init__(self, status, content):
        self.status_code, self.content = status, content


def test_converts_through_the_editor(monkeypatch):
    seen = {}

    def fake_post(url, files, timeout):
        seen["url"], seen["name"] = url, files["data"][0]
        return _Resp(200, b"%PDF-1.7 converted")

    monkeypatch.setenv("COLLABORA_URL", "http://127.0.0.1:9980/")
    monkeypatch.setattr(op.httpx, "post", fake_post)
    assert op.convert_to_pdf(DOCX, "Report Q3.docx") == b"%PDF-1.7 converted"
    assert seen == {"url": "http://127.0.0.1:9980/cool/convert-to/pdf", "name": "Report Q3.docx"}


def test_unknown_extension_gets_a_usable_one(monkeypatch):
    seen = {}
    monkeypatch.setenv("COLLABORA_URL", "http://editor")
    monkeypatch.setattr(op.httpx, "post", lambda url, files, timeout: seen.setdefault("n", files["data"][0]) and _Resp(200, b"%PDF-x"))
    op.convert_to_pdf(XLSX, "attachment.bin")
    assert seen["n"] == "document.docx"


def test_falls_back_when_editor_missing_or_failing(monkeypatch):
    monkeypatch.delenv("COLLABORA_URL", raising=False)
    assert op.convert_to_pdf(DOCX, "a.docx") is None

    monkeypatch.setenv("COLLABORA_URL", "http://editor")
    monkeypatch.setattr(op.httpx, "post", lambda *a, **k: _Resp(403, b"denied"))
    assert op.convert_to_pdf(DOCX, "a.docx") is None

    def boom(*a, **k):
        raise op.httpx.ConnectError("down")
    monkeypatch.setattr(op.httpx, "post", boom)
    assert op.convert_to_pdf(DOCX, "a.docx") is None


def test_size_limit(monkeypatch):
    monkeypatch.setenv("COLLABORA_URL", "http://editor")
    monkeypatch.setenv("OFFICE_PREVIEW_MAX_MB", "0")
    monkeypatch.setattr(op.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("should not call")))
    assert op.convert_to_pdf(DOCX, "a.docx") is None
