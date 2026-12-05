"""App sessions stay signed in while used (sliding SESSION_IDLE_DAYS window);
admin-type sessions keep 24 hours; signing back in on the same phone (e.g.
after a reinstall) replaces its old session without asking for approval."""
from datetime import datetime, timedelta, timezone

import fastapi_mobile_backend_postgresql as backend
from database_models import UserSession
from test_login_approval import env, login  # noqa: F401  (pytest fixture)


def _row(env, token):
    env.db.expire_all()
    return env.db.query(UserSession).filter(UserSession.session_token == token).one()


def _utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def test_app_session_lasts_idle_window(env):
    token = login(env, "phone-1").json()["token"]
    left = _utc(_row(env, token).expires_at) - datetime.now(timezone.utc)
    assert left > timedelta(days=backend.SESSION_IDLE_DAYS - 1)


def test_admin_session_keeps_24_hours(env):
    s = backend.SessionService.create_session(env.db, env.user.id, "admin", "admin_api")
    left = _utc(s.expires_at) - datetime.now(timezone.utc)
    assert timedelta(hours=23) < left <= timedelta(hours=24)


def test_use_pushes_expiry_forward(env):
    token = login(env, "phone-1").json()["token"]
    row = _row(env, token)
    row.expires_at = datetime.now(timezone.utc) + timedelta(days=2)
    env.db.commit()
    assert backend.SessionService.validate_session(env.db, token) is not None
    left = _utc(_row(env, token).expires_at) - datetime.now(timezone.utc)
    assert left > timedelta(days=backend.SESSION_IDLE_DAYS - 1)


def test_expired_session_is_rejected(env):
    token = login(env, "phone-1").json()["token"]
    row = _row(env, token)
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    env.db.commit()
    assert backend.SessionService.validate_session(env.db, token) is None


def test_signed_out_session_stays_out(env):
    token = login(env, "phone-1").json()["token"]
    backend.SessionService.invalidate_session(env.db, token)
    assert backend.SessionService.validate_session(env.db, token) is None


def test_reinstall_on_same_phone_signs_in_without_approval(env):
    old = login(env, "phone-1").json()["token"]
    login(env, "laptop-1", name="MacBook Air", platform="desktop")  # another device exists
    again = login(env, "phone-1")
    assert again.status_code == 200, again.text
    assert _row(env, old).is_active is False
    assert _row(env, old).logout_reason == "replaced"
