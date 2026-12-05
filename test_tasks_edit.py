"""Tasks: priority, editing, removing people, and deadlines on the calendar.
Runs the real app on in-memory SQLite; the bearer token is the username."""

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import fastapi_mobile_backend_postgresql as backend
import org_guests  # noqa: F401  registers guest tables
from database_models import Base, Organization, User


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def get_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    async def fake_token_user(db, token):
        user = db.query(User).filter(User.username == token).first()
        if not user:
            from fastapi import HTTPException
            raise HTTPException(status_code=401, detail="no user")
        return user

    sent = []

    async def fake_send(user_id, payload):
        sent.append((int(user_id), payload))
        return True

    async def noop(*a, **k):
        return None

    monkeypatch.setattr(backend, "_user_for_session_token", fake_token_user)
    monkeypatch.setattr(backend.ws_manager, "send_to_user", fake_send)
    monkeypatch.setattr(backend, "push_to_user", noop)
    monkeypatch.setattr(backend, "_sync_task_to_google", noop)
    backend.app.dependency_overrides[backend.get_database_session] = get_db

    db = Session()
    db.add(Organization(id=1, name="Acme", slug="acme", contact_name="A", contact_email="a@acme.test"))
    for i, (name, privs) in enumerate([("boss", ["assign_tasks"]), ("ann", None), ("ben", None), ("cat", None)]):
        db.add(User(username=name, phone_number=f"+1555100{i:03d}", email=f"{name}@example.test", full_name=name.title(),
                    organization_id=1, user_type="mobile", organization_role="member", org_privileges=privs, is_active=True))
    db.commit()
    db.close()
    client = TestClient(backend.app)

    def call(method, path, who, **kw):
        return client.request(method, path, headers={"Authorization": f"Bearer {who}"}, **kw)

    yield type("Env", (), {"call": staticmethod(call), "sent": sent})
    backend.app.dependency_overrides.pop(backend.get_database_session, None)


def _task(env, **body):
    body.setdefault("title", "Quarterly report")
    body.setdefault("assignee_usernames", ["ann", "ben"])
    r = env.call("POST", "/tasks", "boss", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_priority_defaults_and_validates(env):
    assert _task(env)["priority"] == "normal"
    assert _task(env, priority="Critical")["priority"] == "urgent"
    assert env.call("POST", "/tasks", "boss", json={"title": "x", "priority": "someday"}).status_code == 400


def test_edit_task(env):
    t = _task(env)
    due = (datetime.utcnow() + timedelta(days=3)).replace(microsecond=0)
    r = env.call("PATCH", f"/tasks/{t['task_id']}", "boss",
                 json={"title": "Q3 report", "due_at": due.isoformat(), "priority": "high"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["title"], body["priority"]) == ("Q3 report", "high")
    assert body["due_at"].startswith(due.isoformat()[:16])
    assert any(p["type"] == "task_updated" for _, p in env.sent)
    r = env.call("PATCH", f"/tasks/{t['task_id']}", "boss", json={"clear_due_at": True})
    assert r.json()["due_at"] is None
    # An assignee can't edit it.
    assert env.call("PATCH", f"/tasks/{t['task_id']}", "ann", json={"title": "mine"}).status_code == 403


def test_remove_person_from_task(env):
    t = _task(env)
    assert env.call("DELETE", f"/tasks/{t['task_id']}/assignees/ben", "ann").status_code == 403
    r = env.call("DELETE", f"/tasks/{t['task_id']}/assignees/ben", "boss")
    assert r.status_code == 200, r.text
    assert [a["username"] for a in r.json()["assignees"]] == ["ann"]
    assert env.call("DELETE", f"/tasks/{t['task_id']}/assignees/ben", "boss").status_code == 404
    # Ben no longer sees it.
    assert all(x["task_id"] != t["task_id"] for x in env.call("GET", "/tasks", "ben").json()["tasks"])


def test_remove_from_breakout_team(env):
    r = env.call("POST", "/tasks", "boss", json={"title": "Audit", "is_breakout": True,
                                                  "breakout_groups": [{"name": "Team A", "usernames": ["ann", "cat"]}]})
    t = r.json()
    r = env.call("DELETE", f"/tasks/{t['task_id']}/assignees/cat", "boss")
    assert r.status_code == 200, r.text
    assert r.json()["breakout_groups"][0]["member_usernames"] == ["ann"]


def test_deadlines_show_on_calendar(env):
    due = datetime.utcnow() + timedelta(days=2)
    t = _task(env, due_at=due.isoformat(), priority="urgent")
    _task(env, title="No deadline")
    start = (datetime.utcnow() - timedelta(days=1)).isoformat()
    end = (datetime.utcnow() + timedelta(days=7)).isoformat()
    for who in ("boss", "ann"):
        r = env.call("GET", "/meetings/calendar", who, params={"start": start, "end": end})
        assert r.status_code == 200, r.text
        tasks = r.json()["tasks"]
        assert [x["task_id"] for x in tasks] == [t["task_id"]]
        assert tasks[0]["priority"] == "urgent"
    # Not someone who isn't on it.
    r = env.call("GET", "/meetings/calendar", "cat", params={"start": start, "end": end})
    assert r.json()["tasks"] == []
