"""Drive, Docs, WOPI and download approval.

Runs the drive package on a small FastAPI app over in-memory SQLite, with a
test login dependency (X-Test-User header) in place of session tokens. Set
DRIVE_TEST_DATABASE_URL to a throwaway PostgreSQL database to run the same
tests there (every table is dropped after each test).
"""

import os
from datetime import timedelta

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import drive
from database_models import Base, Organization, User
from drive.content import now
from drive.models import DocumentVersion, DownloadGrant, DownloadRequest, DriveItem
from drive.storage import LocalBlobStorage, set_storage
from org_privileges import has_org_privilege, org_privilege_set


@pytest.fixture
def env(tmp_path):
    url = os.environ.get("DRIVE_TEST_DATABASE_URL")
    if url:
        engine = create_engine(url)
        Base.metadata.drop_all(engine)
    else:
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    set_storage(LocalBlobStorage(str(tmp_path / "blobs")))

    def get_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    def get_current_user(x_test_user: str = Header(...), db=Depends(get_db)):
        user = db.query(User).filter(User.username == x_test_user).first()
        if not user:
            raise HTTPException(status_code=401, detail="no user")
        return user

    app = FastAPI(docs_url=None)
    notified, emailed = [], []

    async def notify(user_ids, payload):
        notified.append((list(user_ids), payload))

    def send_email(to, subject, text, html_body=None):
        emailed.append((to, subject, text))
        return True

    drive.install_drive_routes(app, get_current_user, get_db, None, notify, send_email)

    db = Session()
    db.add_all([
        Organization(id=1, name="Acme", slug="acme", contact_name="A", contact_email="a@example.com"),
        Organization(id=2, name="Globex", slug="globex", contact_name="G", contact_email="g@example.com"),
    ])
    db.add_all([
        User(username="alice", phone_number="+1001", organization_id=1, is_active=True),
        User(username="bob", phone_number="+1002", organization_id=1, is_active=True),
        User(username="acme", phone_number="+1003", organization_id=1, is_active=True,
             user_type="organization", organization_role="viewer"),
        User(username="approver", phone_number="+1004", organization_id=1, is_active=True,
             org_privileges=["approve_downloads"], organization_role="admin"),
        User(username="wildcard", phone_number="+1005", organization_id=1, is_active=True,
             org_privileges=["*"], organization_role="admin"),
        User(username="mallory", phone_number="+2001", organization_id=2, is_active=True),
        User(username="globex", phone_number="+2002", organization_id=2, is_active=True,
             user_type="organization", organization_role="viewer"),
        User(username="siteadmin", phone_number="+9001", organization_id=1, is_active=True, is_admin=True),
    ])
    db.commit()
    client = TestClient(app)

    class Env:
        pass

    e = Env()
    e.client, e.db, e.Session = client, db, Session
    e.notified, e.emailed = notified, emailed
    e.as_ = lambda name: {"X-Test-User": name}
    yield e
    db.close()
    if url:
        Base.metadata.drop_all(engine)
    engine.dispose()


def _doc(env, user="alice", title="Plan"):
    r = env.client.post("/docs", json={"title": title}, headers=env.as_(user))
    assert r.status_code == 201, r.text
    return r.json()


def _request(env, item_id, user="alice"):
    r = env.client.post(f"/drive/items/{item_id}/download-requests", json={"reason": "board pack"}, headers=env.as_(user))
    assert r.status_code == 201, r.text
    return r.json()


def _session(env, doc_id, user="alice"):
    r = env.client.post(f"/docs/{doc_id}/editor-session", headers=env.as_(user))
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


# ── Drive and Docs basics ────────────────────────────────────────────────────

def test_document_has_stable_url_and_versions(env):
    doc = _doc(env)
    assert doc["url"] == f"/docs/{doc['id']}" and doc["version"] == 1
    assert env.client.get(f"/docs/{doc['id']}", headers=env.as_("alice")).json()["title"] == "Plan"
    r = env.client.patch(f"/docs/{doc['id']}", json={"title": "Plan v2"}, headers=env.as_("alice"))
    assert r.json()["title"] == "Plan v2" and r.json()["id"] == doc["id"]
    assert [d["id"] for d in env.client.get("/docs", headers=env.as_("alice")).json()["documents"]] == [doc["id"]]

    token = _session(env, doc["id"])
    r = env.client.post(f"/wopi/files/{doc['id']}/contents", params={"access_token": token}, content=b"edited",
                        headers={"X-WOPI-Override": "PUT"})
    assert r.status_code == 200, r.text
    versions = env.client.get(f"/docs/{doc['id']}/versions", headers=env.as_("alice")).json()["versions"]
    assert [v["version"] for v in versions] == [2, 1]
    alice = env.db.query(User).filter(User.username == "alice").first()
    assert versions[0]["created_by_id"] == alice.id and versions[0]["source"] == "editor"

    r = env.client.post(f"/docs/{doc['id']}/versions/1/restore", headers=env.as_("alice"))
    assert r.status_code == 200 and r.json()["version"] == 3
    body = env.client.get(f"/wopi/files/{doc['id']}/contents", params={"access_token": token}).content
    assert body[:2] == b"PK"  # the blank docx is back


def test_folders_upload_rename_move_delete_and_sharing(env):
    c, a = env.client, env.as_("alice")
    folder = c.post("/drive/folders", json={"name": "Reports"}, headers=a).json()
    sub = c.post("/drive/folders", json={"name": "Q1", "parent_id": folder["id"]}, headers=a).json()
    up = c.post("/drive/files", files={"file": ("notes.txt", b"hello", "text/plain")},
                data={"parent_id": sub["id"]}, headers=a)
    assert up.status_code == 201 and up.json()["size"] == 5
    file_id = up.json()["id"]

    got = c.get(f"/drive/folders/{folder['id']}", headers=a).json()
    assert [i["name"] for i in got["items"]] == ["Q1"]
    assert c.get(f"/drive/items/{file_id}", headers=env.as_("bob")).status_code == 404

    # Sharing the top folder gives bob access to everything inside it.
    assert c.post(f"/drive/items/{folder['id']}/permissions", json={"username": "bob"}, headers=a).status_code == 201
    assert c.get(f"/drive/items/{file_id}", headers=env.as_("bob")).json()["role"] == "viewer"
    assert c.patch(f"/drive/items/{file_id}", json={"name": "x"}, headers=env.as_("bob")).status_code == 403

    assert c.patch(f"/drive/items/{file_id}", json={"name": "renamed.txt"}, headers=a).json()["name"] == "renamed.txt"
    assert c.patch(f"/drive/items/{folder['id']}", json={"parent_id": sub["id"]}, headers=a).status_code == 400
    moved = c.patch(f"/drive/items/{file_id}", json={"parent_id": None}, headers=a).json()
    assert moved["parent_id"] is None
    assert c.get("/drive/items", headers=a).json()["items"][-1]["id"] == file_id

    assert c.delete(f"/drive/items/{folder['id']}", headers=a).json()["count"] == 2
    assert c.get(f"/drive/folders/{sub['id']}", headers=a).status_code == 404


# ── Cross-organization access ────────────────────────────────────────────────

def test_cross_organization_access_is_denied_everywhere(env):
    c, m = env.client, env.as_("mallory")
    doc = _doc(env)
    folder = c.post("/drive/folders", json={"name": "Acme only"}, headers=env.as_("alice")).json()
    c.patch(f"/drive/items/{doc['id']}", json={"visibility": "organization"}, headers=env.as_("alice"))
    assert c.get(f"/docs/{doc['id']}", headers=env.as_("bob")).status_code == 200  # same org: visible

    for path in (f"/drive/items/{doc['id']}", f"/docs/{doc['id']}", f"/drive/folders/{folder['id']}",
                 f"/docs/{doc['id']}/versions", f"/drive/items/{doc['id']}/permissions"):
        assert c.get(path, headers=m).status_code == 404, path
    assert c.get("/drive/items", params={"parent_id": folder["id"]}, headers=m).status_code == 404
    assert c.post(f"/docs/{doc['id']}/editor-session", headers=m).status_code == 404
    assert c.patch(f"/docs/{doc['id']}", json={"title": "pwned"}, headers=m).status_code == 404
    assert c.delete(f"/drive/items/{doc['id']}", headers=m).status_code == 404
    assert c.post("/drive/folders", json={"name": "x", "parent_id": folder["id"]}, headers=m).status_code == 404
    assert c.post(f"/drive/items/{doc['id']}/download-requests", json={"reason": "please"}, headers=m).status_code == 404
    # Mallory's own lists never include Acme items, even organization-visible ones or by search.
    assert c.get("/docs", headers=m).json()["documents"] == []
    assert c.get("/drive/items", params={"view": "organization"}, headers=m).json()["items"] == []
    assert c.get("/drive/items", params={"q": "Plan"}, headers=m).json()["items"] == []
    # Alice cannot share into another organization.
    assert c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "mallory"},
                  headers=env.as_("alice")).status_code == 404

    # Another organization's account cannot see or decide Acme's requests.
    req = _request(env, doc["id"])
    g = env.as_("globex")
    assert c.get(f"/drive/download-requests/{req['id']}", headers=g).status_code == 404
    assert c.post(f"/drive/download-requests/{req['id']}/approve", json={}, headers=g).status_code == 404
    assert c.get("/drive/download-requests", params={"scope": "review"}, headers=g).json()["requests"] == []
    # is_admin without a superadmin/admin role is not exempt from the tenant boundary.
    env.db.query(User).filter(User.username == "siteadmin").update({User.organization_id: 2})
    env.db.commit()
    assert c.get(f"/docs/{doc['id']}", headers=env.as_("siteadmin")).status_code == 404


# ── Download approval ────────────────────────────────────────────────────────

def test_no_download_or_export_without_an_approved_grant(env):
    doc = _doc(env)
    a = env.as_("alice")
    assert env.client.get(f"/drive/items/{doc['id']}/content", headers=a).status_code == 403
    assert env.client.get(f"/docs/{doc['id']}/export", headers=a).status_code == 403
    assert env.client.get(f"/docs/{doc['id']}/export", params={"grant": "made-up"}, headers=a).status_code == 403
    req = _request(env, doc["id"])
    r = env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=a)
    assert r.status_code == 403 and "pending" in r.json()["detail"]


def test_rejected_request_cannot_get_a_grant(env):
    doc = _doc(env)
    req = _request(env, doc["id"])
    r = env.client.post(f"/drive/download-requests/{req['id']}/reject", json={"note": "not needed"},
                        headers=env.as_("approver"))
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    assert [h["action"] for h in r.json()["history"]] == ["requested", "rejected"]
    r = env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=env.as_("alice"))
    assert r.status_code == 403
    # A decided request cannot be flipped to approved afterwards.
    assert env.client.post(f"/drive/download-requests/{req['id']}/approve", json={},
                           headers=env.as_("acme")).status_code == 409


def test_approved_download_is_single_use_and_pinned_to_the_approved_version(env):
    doc = _doc(env)
    req = _request(env, doc["id"])
    r = env.client.post(f"/drive/download-requests/{req['id']}/approve", json={"valid_hours": 2},
                        headers=env.as_("acme"))
    assert r.status_code == 200 and r.json()["approved_version"] == 1

    # Later edits are not covered by the approval.
    token = _session(env, doc["id"])
    env.client.post(f"/wopi/files/{doc['id']}/contents", params={"access_token": token}, content=b"secret v2")

    # Only the requester can use the approval.
    assert env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=env.as_("bob")).status_code == 404
    grant = env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=env.as_("alice")).json()
    assert env.client.get(grant["download_url"], headers=env.as_("bob")).status_code == 403
    r = env.client.get(f"/docs/{doc['id']}/export", params={"grant": grant["grant"]}, headers=env.as_("alice"))
    assert r.status_code == 200 and r.content[:2] == b"PK" and b"secret" not in r.content
    assert "Plan.docx" in r.headers["content-disposition"]
    assert env.client.get(grant["download_url"], headers=env.as_("alice")).status_code == 403  # used


def test_expired_approval_and_expired_grant_are_refused(env):
    doc = _doc(env)
    req = _request(env, doc["id"])
    env.client.post(f"/drive/download-requests/{req['id']}/approve", json={}, headers=env.as_("approver"))

    grant = env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=env.as_("alice")).json()
    row = env.db.query(DownloadGrant).one()
    row.expires_at = now() - timedelta(seconds=1)
    env.db.commit()
    r = env.client.get(grant["download_url"], headers=env.as_("alice"))
    assert r.status_code == 403 and "expired" in r.json()["detail"]

    # Approval itself expired: no new grant, and status reads "expired".
    env.db.query(DownloadRequest).update({DownloadRequest.expires_at: now() - timedelta(minutes=1)})
    env.db.commit()
    r = env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=env.as_("alice"))
    assert r.status_code == 403 and "expired" in r.json()["detail"]
    assert env.client.get(f"/drive/download-requests/{req['id']}", headers=env.as_("alice")).json()["status"] == "expired"


def test_revoked_approval_kills_outstanding_grants(env):
    doc = _doc(env)
    req = _request(env, doc["id"])
    env.client.post(f"/drive/download-requests/{req['id']}/approve", json={}, headers=env.as_("approver"))
    grant = env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=env.as_("alice")).json()
    assert env.client.post(f"/drive/download-requests/{req['id']}/revoke", json={},
                           headers=env.as_("acme")).json()["status"] == "revoked"
    assert env.client.get(grant["download_url"], headers=env.as_("alice")).status_code == 403


def test_decoy_documents_follow_the_same_download_policy(env):
    a = env.as_("alice")
    up = env.client.post("/drive/files", files={"file": ("invoice.pdf", b"%PDF-decoy", "application/pdf")},
                         data={"is_decoy": "true"}, headers=a).json()
    assert up["is_decoy"] is True
    assert env.client.get(f"/drive/items/{up['id']}/content", headers=a).status_code == 403
    req = _request(env, up["id"])
    assert env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=a).status_code == 403
    env.client.post(f"/drive/download-requests/{req['id']}/approve", json={}, headers=env.as_("acme"))
    grant = env.client.post(f"/drive/download-requests/{req['id']}/grant", headers=a).json()
    r = env.client.get(f"/drive/items/{up['id']}/content", params={"grant": grant["grant"]}, headers=a)
    assert r.status_code == 200 and r.content == b"%PDF-decoy"


def test_only_explicit_approvers_decide(env):
    doc = _doc(env, user="bob")
    req = _request(env, doc["id"], user="bob")
    c = env.client
    for name in ("alice", "wildcard", "siteadmin"):
        assert c.post(f"/drive/download-requests/{req['id']}/approve", json={}, headers=env.as_(name)).status_code in (403, 404), name
    assert c.get("/drive/download-requests", params={"scope": "review"}, headers=env.as_("wildcard")).status_code == 403
    review = c.get("/drive/download-requests", params={"scope": "review"}, headers=env.as_("approver")).json()
    assert [r["id"] for r in review["requests"]] == [req["id"]]

    # An approver cannot approve their own request; the organization account can.
    own_doc = _doc(env, user="approver")
    own = _request(env, own_doc["id"], user="approver")
    assert c.post(f"/drive/download-requests/{own['id']}/approve", json={}, headers=env.as_("approver")).status_code == 403
    assert c.post(f"/drive/download-requests/{own['id']}/approve", json={}, headers=env.as_("acme")).status_code == 200


def test_approve_downloads_privilege_must_be_granted_by_name():
    class U:
        is_admin = False
        user_type = "mobile"

    star, named = U(), U()
    star.org_privileges = ["*"]
    named.org_privileges = ["approve_downloads"]
    assert "broadcast" in org_privilege_set(star) and not has_org_privilege(star, "approve_downloads")
    assert has_org_privilege(named, "approve_downloads")


# ── WOPI ─────────────────────────────────────────────────────────────────────

def test_wopi_token_for_one_document_cannot_open_another(env):
    doc_a = _doc(env, title="A")
    doc_b = _doc(env, title="B")
    token_a = _session(env, doc_a["id"])
    c = env.client
    assert c.get(f"/wopi/files/{doc_a['id']}", params={"access_token": token_a}).status_code == 200
    for method, path in (("get", f"/wopi/files/{doc_b['id']}"), ("get", f"/wopi/files/{doc_b['id']}/contents"),
                         ("post", f"/wopi/files/{doc_b['id']}/contents")):
        r = getattr(c, method)(path, params={"access_token": token_a}, **({"content": b"x"} if method == "post" else {}))
        assert r.status_code == 401, path
    assert c.get(f"/wopi/files/{doc_a['id']}", params={"access_token": "guess"}).status_code == 401
    assert c.get(f"/wopi/files/{doc_a['id']}").status_code == 401

    # Bob's token for a document he can view is read-only and bound to bob.
    c.post(f"/drive/items/{doc_b['id']}/permissions", json={"username": "bob"}, headers=env.as_("alice"))
    token_bob = _session(env, doc_b["id"], user="bob")
    info = c.get(f"/wopi/files/{doc_b['id']}", params={"access_token": token_bob}).json()
    bob = env.db.query(User).filter(User.username == "bob").first()
    assert info["UserId"] == str(bob.id) and info["UserCanWrite"] is False and info["DisableExport"] is True
    assert c.post(f"/wopi/files/{doc_b['id']}/contents", params={"access_token": token_bob}, content=b"x").status_code == 401
    assert c.post(f"/wopi/files/{doc_a['id']}/contents", params={"access_token": token_bob}, content=b"x").status_code == 401

    # Access is re-checked on every call: unsharing kills bob's token at once.
    c.delete(f"/drive/items/{doc_b['id']}/permissions/{bob.id}", headers=env.as_("alice"))
    assert c.get(f"/wopi/files/{doc_b['id']}", params={"access_token": token_bob}).status_code == 401


def test_wopi_locks_and_stale_saves(env):
    doc = _doc(env)
    token = _session(env, doc["id"])
    c, url = env.client, f"/wopi/files/{doc['id']}"
    p = {"access_token": token}
    assert c.post(url, params=p, headers={"X-WOPI-Override": "LOCK", "X-WOPI-Lock": "L1"}).status_code == 200
    assert c.post(url, params=p, headers={"X-WOPI-Override": "GET_LOCK"}).headers["X-WOPI-Lock"] == "L1"
    r = c.post(url, params=p, headers={"X-WOPI-Override": "LOCK", "X-WOPI-Lock": "L2"})
    assert r.status_code == 409 and r.headers["X-WOPI-Lock"] == "L1"
    r = c.post(url + "/contents", params=p, content=b"v2", headers={"X-WOPI-Override": "PUT", "X-WOPI-Lock": "L2"})
    assert r.status_code == 409
    r = c.post(url + "/contents", params=p, content=b"v2", headers={"X-WOPI-Override": "PUT", "X-WOPI-Lock": "L1"})
    assert r.status_code == 200 and r.headers["X-WOPI-ItemVersion"] == "2"
    assert c.post(url, params=p, headers={"X-WOPI-Override": "UNLOCK", "X-WOPI-Lock": "L1"}).status_code == 200

    # A save based on an older copy is refused instead of overwriting.
    r = c.post(url + "/contents", params=p, content=b"stale",
               headers={"X-WOPI-Override": "PUT", "X-COOL-WOPI-Timestamp": "2000-01-01T00:00:00Z"})
    assert r.status_code == 409 and r.json()["COOLStatusCode"] == 1010
    current = c.get(url, params=p).json()["LastModifiedTime"]
    r = c.post(url + "/contents", params=p, content=b"fresh",
               headers={"X-WOPI-Override": "PUT", "X-COOL-WOPI-Timestamp": current})
    assert r.status_code == 200
    assert env.db.query(DocumentVersion).filter(DocumentVersion.item_id == doc["id"]).count() == 3


def test_expired_or_revoked_editor_tokens_are_refused(env):
    from drive.models import EditorToken

    doc = _doc(env)
    token = _session(env, doc["id"])
    env.db.query(EditorToken).update({EditorToken.expires_at: now() - timedelta(seconds=1)})
    env.db.commit()
    assert env.client.get(f"/wopi/files/{doc['id']}", params={"access_token": token}).status_code == 401

    token = _session(env, doc["id"])
    env.client.delete(f"/drive/items/{doc['id']}", headers=env.as_("alice"))
    assert env.client.get(f"/wopi/files/{doc['id']}", params={"access_token": token}).status_code == 401
    assert env.db.query(DriveItem).filter(DriveItem.id == doc["id"]).one().deleted_at is not None


def test_backend_mounts_drive_package():
    import fastapi_mobile_backend_postgresql as backend

    paths = {getattr(r, "path", "") for r in backend.app.routes}
    assert {"/drive/items/{item_id}", "/drive/folders/{folder_id}", "/docs", "/docs/{doc_id}",
            "/wopi/files/{file_id}", "/drive/downloads/{grant}"} <= paths
    assert "/admin/drive/folders" in paths  # the superadmin archive is untouched


def test_blank_document_needs_no_body(env):
    r = env.client.post("/docs", headers=env.as_("alice"))
    assert r.status_code == 201 and r.json()["title"] == "Untitled document"
    # Members without an organization have no Drive.
    env.db.add(User(username="loner", phone_number="+3001", is_active=True))
    env.db.commit()
    assert env.client.post("/docs", headers=env.as_("loner")).status_code == 403


# ── What the Drive frontend needs ────────────────────────────────────────────

def test_names_counts_recent_and_decoy_flag_visibility(env):
    c, a = env.client, env.as_("alice")
    folder = c.post("/drive/folders", json={"name": "Board"}, headers=a).json()
    c.post("/drive/files", files={"file": ("a.txt", b"12345", "text/plain")}, data={"parent_id": folder["id"]}, headers=a)
    decoy = c.post("/drive/files", files={"file": ("b.pdf", b"%PDF", "application/pdf")},
                   data={"parent_id": folder["id"], "is_decoy": "true"}, headers=a).json()
    doc = _doc(env)

    root = c.get("/drive/items", headers=a).json()["items"]
    card = next(i for i in root if i["id"] == folder["id"])
    assert card["item_count"] == 2 and card["total_size"] == 9
    assert card["owner"]["username"] == "alice" and card["updated_by"]["username"] == "alice"

    recent = c.get("/drive/items", params={"view": "recent"}, headers=a).json()["items"]
    assert recent[0]["id"] == doc["id"] and {i["kind"] for i in recent} == {"file", "document"}

    # Only the owner learns an item is a decoy.
    c.post(f"/drive/items/{folder['id']}/permissions", json={"username": "bob"}, headers=a)
    assert c.get(f"/drive/items/{decoy['id']}", headers=a).json()["is_decoy"] is True
    assert "is_decoy" not in c.get(f"/drive/items/{decoy['id']}", headers=env.as_("bob")).json()
    assert all("is_decoy" not in i for i in c.get("/drive/items", params={"view": "recent"}, headers=env.as_("bob")).json()["items"])


def test_drive_me_reports_approver_status(env):
    me = env.client.get("/drive/me", headers=env.as_("alice")).json()
    assert me["organization"]["name"] == "Acme" and me["can_approve_downloads"] is False
    doc = _doc(env)
    _request(env, doc["id"])
    for name, can in (("approver", True), ("acme", True), ("wildcard", False), ("siteadmin", False), ("globex", True)):
        me = env.client.get("/drive/me", headers=env.as_(name)).json()
        assert me["can_approve_downloads"] is can, name
    assert env.client.get("/drive/me", headers=env.as_("approver")).json()["pending_download_reviews"] == 1
    assert env.client.get("/drive/me", headers=env.as_("globex")).json()["pending_download_reviews"] == 0


def test_review_list_names_requester_and_item(env):
    doc = _doc(env, title="Budget")
    _request(env, doc["id"])
    row = env.client.get("/drive/download-requests", params={"scope": "review"}, headers=env.as_("approver")).json()["requests"][0]
    assert row["item_name"] == "Budget" and row["requester"]["username"] == "alice" and row["approver"] is None
    r = env.client.post(f"/drive/download-requests/{row['id']}/approve", json={}, headers=env.as_("approver")).json()
    assert r["approver"]["username"] == "approver"


def test_viewer_session_previews_files_read_only(env, monkeypatch):
    import drive.wopi as wopi

    c, a = env.client, env.as_("alice")
    pdf = c.post("/drive/files", files={"file": ("invoice.pdf", b"%PDF-1.4 body", "application/pdf")}, headers=a).json()
    odd = c.post("/drive/files", files={"file": ("data.xyz", b"??", "application/octet-stream")}, headers=a).json()

    # No editor configured: still a token, but no editor URL.
    s = c.post(f"/drive/items/{pdf['id']}/viewer-session", headers=a).json()
    assert s["can_write"] is False and s["editor_url"] is None

    async def fake_actions():
        return {"pdf": {"view": "https://office.example/browser/abc/cool.html?<ui=UI_LLCC&>"},
                "docx": {"edit": "https://office.example/browser/abc/cool.html?", "view": "https://office.example/v?"}}

    monkeypatch.setattr(wopi, "_discovery_actions", fake_actions)
    s = c.post(f"/drive/items/{pdf['id']}/viewer-session", headers=a).json()
    assert s["editor_url"].startswith("https://office.example/browser/abc/cool.html?WOPISrc=")
    assert "%3Cui" not in s["editor_url"] and pdf["id"] in s["editor_url"]
    assert c.post(f"/drive/items/{odd['id']}/viewer-session", headers=a).status_code == 415
    doc = _doc(env)
    assert c.post(f"/docs/{doc['id']}/editor-session", headers=a).json()["editor_url"].startswith("https://office.example/browser/")
    assert c.post(f"/drive/items/{doc['id']}/viewer-session", headers=a).json()["editor_url"].startswith("https://office.example/v")

    token = s["access_token"]
    info = c.get(f"/wopi/files/{pdf['id']}", params={"access_token": token}).json()
    assert info["BaseFileName"] == "invoice.pdf" and info["UserCanWrite"] is False and info["DisableExport"] is True
    assert c.get(f"/wopi/files/{pdf['id']}/contents", params={"access_token": token}).content == b"%PDF-1.4 body"
    assert c.post(f"/wopi/files/{pdf['id']}/contents", params={"access_token": token}, content=b"x").status_code == 401
    # A document opened through the viewer cannot be saved either, even by its owner.
    vt = c.post(f"/drive/items/{doc['id']}/viewer-session", headers=a).json()["access_token"]
    assert c.post(f"/wopi/files/{doc['id']}/contents", params={"access_token": vt}, content=b"x").status_code == 401
    # Other organizations and other files stay out of reach.
    assert c.post(f"/drive/items/{pdf['id']}/viewer-session", headers=env.as_("mallory")).status_code == 404
    assert c.get(f"/wopi/files/{odd['id']}", params={"access_token": token}).status_code == 401
    folder = c.post("/drive/folders", json={"name": "F"}, headers=a).json()
    assert c.post(f"/drive/items/{folder['id']}/viewer-session", headers=a).status_code == 404


# ── Platform admins ──────────────────────────────────────────────────────────

def test_platform_superadmin_and_admin_reach_every_organization(env):
    env.db.add_all([
        User(username="super", phone_number="+9101", is_active=True, is_admin=True, admin_role="superadmin"),
        User(username="plat", phone_number="+9102", is_active=True, is_admin=True, admin_role="admin"),
        User(username="oper", phone_number="+9103", is_active=True, is_admin=True, admin_role="operator"),
    ])
    env.db.commit()
    c = env.client
    acme_doc = _doc(env)                      # alice, org 1, private
    globex_doc = _doc(env, user="mallory")    # org 2, private
    req = _request(env, globex_doc["id"], user="mallory")

    for name in ("super", "plat"):
        h = env.as_(name)
        me = c.get("/drive/me", headers=h).json()
        assert me["is_site_admin"] is True and me["has_drive"] is True
        assert {o["id"] for o in me["organizations"]} == {1, 2}
        # Any item, any organization, as owner.
        for doc in (acme_doc, globex_doc):
            r = c.get(f"/drive/items/{doc['id']}", headers=h)
            assert r.status_code == 200 and r.json()["role"] == "owner", name
        # Lists need an organization picked; then everything at the top level shows.
        assert c.get("/drive/items", params={"view": "all"}, headers=h).status_code == 400
        h2 = {**h, "X-Drive-Organization": "2"}
        assert [i["id"] for i in c.get("/drive/items", params={"view": "all"}, headers=h2).json()["items"]] == [globex_doc["id"]]
        assert c.get("/drive/me", headers=h2).json()["can_approve_downloads"] is True
        assert c.get("/drive/download-requests", params={"scope": "review"}, headers=h2).json()["requests"][0]["id"] == req["id"]
        assert c.get("/drive/items", params={"view": "all"}, headers={**h, "X-Drive-Organization": "99"}).status_code == 404
    # New items land in the picked organization.
    folder = c.post("/drive/folders", json={"name": "Audit"}, headers={**env.as_("super"), "X-Drive-Organization": "1"}).json()
    assert folder["organization_id"] == 1
    assert c.get(f"/drive/items/{folder['id']}", headers=env.as_("alice")).status_code == 404  # private to its owner
    assert c.post(f"/drive/download-requests/{req['id']}/approve", json={}, headers=env.as_("plat")).status_code == 200

    # Operators, plain is_admin without a role, and members of other orgs are still kept out.
    assert c.get(f"/drive/items/{acme_doc['id']}", headers=env.as_("oper")).status_code == 404
    assert c.get(f"/drive/items/{acme_doc['id']}", headers=env.as_("mallory")).status_code == 404
    assert c.get("/drive/items", params={"view": "all"}, headers=env.as_("alice")).status_code == 403
    assert c.get("/drive/items", params={"view": "all"}, headers=env.as_("acme")).status_code == 200


def test_chat_files_show_under_shared_with_me(env, tmp_path, monkeypatch):
    from database_models import Group, GroupMember, Media, Message

    monkeypatch.setenv("MEDIA_UPLOAD_DIR", str(tmp_path / "media"))
    (tmp_path / "media").mkdir()
    db = env.db
    ids = {u.username: u.id for u in db.query(User).all()}
    db.add(Group(id=7, name="Board", created_by=ids["alice"]))
    db.add_all([GroupMember(group_id=7, user_id=ids["alice"]), GroupMember(group_id=7, user_id=ids["bob"])])
    db.commit()

    def attach(name, sender, recipient=None, group=None, **extra):
        msg = Message(sender_id=ids[sender], recipient_id=ids[recipient] if recipient else None, group_id=group,
                      encrypted_content="x", content_type="file", is_deleted=extra.pop("deleted", False))
        db.add(msg)
        db.flush()
        path = tmp_path / "media" / f"{name}.bin"
        path.write_bytes(b"bytes of " + name.encode())
        media = Media(media_id=f"m-{name}", filename=name, file_size=len(name), media_type=extra.pop("media_type", "document"),
                      content_type=extra.pop("content_type", "application/pdf"), encrypted_file_path=str(path),
                      message_id=msg.id, sender_id=ids[sender], recipient_id=ids[recipient] if recipient else None,
                      group_id=group, **extra)
        db.add(media)
        db.commit()

    attach("to-bob.pdf", "alice", "bob")
    attach("from-bob.pdf", "bob", "alice")
    attach("board.pdf", "bob", group=7)
    attach("once.pdf", "bob", "alice", auto_delete=True)
    attach("gone.pdf", "bob", "alice", deleted=True)
    attach("voice.m4a", "bob", "alice", content_type="audio/mp4", media_type="voice")
    attach("private.pdf", "bob", "acme")

    shared = env.client.get("/drive/items?view=shared", headers=env.as_("alice")).json()["items"]
    chat = {i["name"]: i for i in shared if i.get("source") == "chat"}
    assert set(chat) == {"to-bob.pdf", "from-bob.pdf", "board.pdf"}
    assert chat["to-bob.pdf"]["chat"]["direction"] == "sent"
    assert chat["from-bob.pdf"]["chat"]["where"]["person"]["username"] == "bob"
    assert chat["board.pdf"]["chat"]["where"] == {"type": "group", "id": 7, "name": "Board"}
    assert chat["from-bob.pdf"]["id"] == "chat-m-from-bob.pdf"

    # Opening makes alice's private copy, once, and the list then points at it.
    r = env.client.post("/drive/chat-files/m-from-bob.pdf/open", headers=env.as_("alice"))
    assert r.status_code == 200, r.text
    copy = r.json()
    assert copy["kind"] == "file" and copy["role"] == "owner" and copy["owner_id"] == ids["alice"]
    again = env.client.post("/drive/chat-files/m-from-bob.pdf/open", headers=env.as_("alice")).json()
    assert again["id"] == copy["id"]
    shared = env.client.get("/drive/items?view=shared", headers=env.as_("alice")).json()["items"]
    assert any(i["id"] == copy["id"] and i["source"] == "chat" for i in shared)
    # ...but not in My Drive, Recent or search.
    for view in ("mine", "recent"):
        names = [i["name"] for i in env.client.get(f"/drive/items?view={view}", headers=env.as_("alice")).json()["items"]]
        assert "from-bob.pdf" not in names
    assert env.client.get("/drive/items?q=from-bob", headers=env.as_("alice")).json()["items"] == []
    # The copy goes through download approval like any Drive file.
    _request(env, copy["id"])

    # Excluded attachments and other people's chats cannot be opened.
    for media_id in ("m-once.pdf", "m-gone.pdf", "m-voice.m4a", "m-private.pdf"):
        assert env.client.post(f"/drive/chat-files/{media_id}/open", headers=env.as_("alice")).status_code == 404
    # mallory (another organization) sees none of it.
    names = [i["name"] for i in env.client.get("/drive/items?view=shared", headers=env.as_("mallory")).json()["items"]]
    assert names == []


# ── Collaborators: owner, history, presence, editor identity ────────────────

def test_share_returns_share_owner_and_history(env, tmp_path):
    c, a = env.client, env.as_("alice")
    doc = _doc(env)
    r = c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "bob", "role": "viewer"}, headers=a)
    assert r.status_code == 201
    assert r.json()["share"]["username"] == "bob" and r.json()["share"]["role"] == "viewer"
    assert r.json()["previous_role"] is None and r.json()["share"]["color"].startswith("#")
    r = c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "bob", "role": "editor"}, headers=a)
    assert r.json()["previous_role"] == "viewer" and r.json()["share"]["role"] == "editor"
    # Posting the same role again records nothing new.
    c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "bob", "role": "editor"}, headers=a)
    c.patch(f"/drive/items/{doc['id']}", json={"visibility": "organization"}, headers=a)
    bob = env.db.query(User).filter(User.username == "bob").first()
    assert c.delete(f"/drive/items/{doc['id']}/permissions/{bob.id}", headers=a).status_code == 200

    listing = c.get(f"/drive/items/{doc['id']}/permissions", headers=a).json()
    assert listing["owner"]["username"] == "alice" and listing["shares"] == []

    events = c.get(f"/drive/items/{doc['id']}/permissions/audit", headers=a).json()["events"]
    assert [(e["action"], e["old_role"], e["new_role"]) for e in events] == [
        ("removed", "editor", None), ("visibility", "private", "organization"),
        ("role_changed", "viewer", "editor"), ("added", None, "viewer")]
    assert events[-1]["actor"]["name"] == "alice" and events[-1]["target"]["name"] == "bob"
    # History is for the owner only.
    assert c.get(f"/drive/items/{doc['id']}/permissions/audit", headers=env.as_("bob")).status_code in (403, 404)


def test_presence_heartbeat_list_and_expiry(env, monkeypatch):
    from datetime import timedelta as td

    from drive.models import DrivePresence

    c, a = env.client, env.as_("alice")
    doc = _doc(env)
    c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "bob", "role": "viewer"}, headers=a)
    assert c.post(f"/docs/{doc['id']}/presence", json={}, headers=a).status_code == 200
    # A viewer is read-only even if the page says otherwise.
    assert c.post(f"/docs/{doc['id']}/presence", json={"read_only": False}, headers=env.as_("bob")).status_code == 200
    users = c.get(f"/drive/items/{doc['id']}/presence", headers=a).json()["users"]
    assert {(u["username"], u["read_only"]) for u in users} == {("alice", False), ("bob", True)}
    items = c.get("/drive/items", params={"view": "recent"}, headers=a).json()["items"]
    assert next(d for d in items if d["id"] == doc["id"])["editing_now"] == 2

    # Leaving and going stale both remove people.
    assert c.delete(f"/docs/{doc['id']}/presence", headers=env.as_("bob")).status_code == 200
    db = env.Session()
    db.query(DrivePresence).update({DrivePresence.seen_at: DrivePresence.seen_at - td(minutes=5)})
    db.commit()
    db.close()
    assert c.get(f"/drive/items/{doc['id']}/presence", headers=a).json()["users"] == []
    # Outsiders cannot ping or read presence.
    assert c.post(f"/docs/{doc['id']}/presence", json={}, headers=env.as_("mallory")).status_code in (403, 404)
    assert c.get(f"/drive/items/{doc['id']}/presence", headers=env.as_("mallory")).status_code in (403, 404)


def test_editor_identity_and_signed_avatar(env, tmp_path, monkeypatch):
    import drive.wopi as wopi

    monkeypatch.setattr(wopi, "PUBLIC_API_URL", "https://api.example.test")
    pic = tmp_path / "alice.png"
    pic.write_bytes(b"\x89PNG\r\n\x1a\nfake")
    db = env.Session()
    alice = db.query(User).filter(User.username == "alice").first()
    alice.profile_picture_path, alice.email = str(pic), "alice@example.com"
    db.commit()
    alice_id = alice.id
    db.close()

    doc = _doc(env)
    info = env.client.get(f"/wopi/files/{doc['id']}", params={"access_token": _session(env, doc["id"])}).json()
    assert info["EnableShare"] is False and info["HideUserList"] == "desktop,tablet,mobile"
    extra = info["UserExtraInfo"]
    assert extra["mail"] == "alice@example.com" and extra["color"].startswith("#")
    assert extra["avatar"].startswith(f"https://api.example.test/drive/avatars/{alice_id}?")

    path = extra["avatar"].replace("https://api.example.test", "")
    r = env.client.get(path)
    assert r.status_code == 200 and r.content.startswith(b"\x89PNG")
    assert env.client.get(path.replace("sig=", "sig=0")).status_code == 404
    assert env.client.get(f"/drive/avatars/{alice_id}?exp=9999999999&sig=deadbeef").status_code == 404


def test_share_notifies_in_app_and_by_email(env):
    import time as _t

    db = env.Session()
    bob = db.query(User).filter(User.username == "bob").first()
    bob.email, bob_id = "bob@example.com", bob.id
    db.commit()
    db.close()
    c, a = env.client, env.as_("alice")
    doc = _doc(env, title="Board plan")
    c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "bob", "role": "viewer"}, headers=a)
    assert len(env.notified) == 1
    ids, payload = env.notified[0]
    assert ids == [bob_id] and payload["type"] == "drive_item_shared"
    d = payload["data"]
    assert d["name"] == "Board plan" and d["role"] == "viewer" and d["changed"] is False
    assert d["url"].endswith(f"/docs/{doc['id']}") and "Board plan" in d["text"]
    for _ in range(50):
        if env.emailed:
            break
        _t.sleep(0.02)
    assert env.emailed and env.emailed[0][0] == "bob@example.com" and "Board plan" in env.emailed[0][1]

    # Role change: in-app only, no second email. Same role again: nothing.
    c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "bob", "role": "editor"}, headers=a)
    c.post(f"/drive/items/{doc['id']}/permissions", json={"username": "bob", "role": "editor"}, headers=a)
    _t.sleep(0.1)
    assert len(env.notified) == 2 and env.notified[1][1]["data"]["changed"] is True
    assert len(env.emailed) == 1
