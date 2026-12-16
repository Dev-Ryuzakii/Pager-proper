from datetime import datetime, timedelta, timezone
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

import fastapi_mobile_backend_postgresql as backend


def test_replaced_token_has_specific_unauthorized_reason(monkeypatch):
    monkeypatch.setattr(backend.SessionService, "validate_session", lambda db, token: None)

    class Query:
        def __init__(self, row):
            self.row = row

        def filter(self, *args):
            return self

        def first(self):
            return self.row

    class DB:
        def query(self, model):
            if model is backend.LinkedDevice:
                return Query(None)
            if model is backend.UserSession:
                return Query(SimpleNamespace(logout_reason="replaced"))
            raise AssertionError(model)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(backend._user_for_session_token(DB(), "old-token"))
    assert exc.value.status_code == 401
    assert exc.value.detail == "Session replaced by another login"


def test_replaced_device_socket_is_closed_without_closing_other_devices():
    manager = backend.ConnectionManager()
    old_ws, other_ws = AsyncMock(), AsyncMock()
    manager._connections[7] = {"old-web": old_ws, "phone": other_ws}
    manager._devices["old-web"] = {"device_id": "old-web"}
    manager._devices["phone"] = {"device_id": "phone"}
    manager._usernames[7] = "admin"
    manager.broadcast_online_status = AsyncMock()

    closed = asyncio.run(manager.disconnect_devices(7, {"old-web"}))

    assert closed == 1
    old_ws.close.assert_awaited_once_with(code=4001, reason="session_replaced")
    other_ws.close.assert_not_awaited()
    assert set(manager._connections[7]) == {"phone"}
    manager.broadcast_online_status.assert_awaited_once()


def test_idle_socket_closes_after_replacement_in_another_worker(monkeypatch):
    class Query:
        def __init__(self, db, model):
            self.db = db
            self.model = model

        def filter(self, *args):
            return self

        def first(self):
            if self.model is backend.User:
                return SimpleNamespace(id=7, username="admin", is_active=True,
                                       suspended_at=None, is_admin=True)
            self.db.session_reads += 1
            if self.db.session_reads == 1:
                return None  # The active-session check sees the revocation.
            return SimpleNamespace(logout_reason="replaced")

    class DB:
        def __init__(self):
            self.session_reads = 0

        def query(self, model):
            return Query(self, model)

        def close(self):
            pass

    initial_db, check_db = DB(), DB()
    sessions = iter([initial_db, check_db])
    monkeypatch.setattr(backend.db_config, "get_session", lambda: next(sessions))
    monkeypatch.setattr(backend.SessionService, "validate_session",
                        lambda db, token: SimpleNamespace(user_id=7))
    monkeypatch.setattr(backend, "_ws_auth_blocked", lambda token: False)
    monkeypatch.setattr(backend, "_ws_auth_ok", lambda token: None)
    monkeypatch.setattr(backend, "flush_pending_ice", AsyncMock())
    monkeypatch.setattr(backend.ws_manager, "connect", AsyncMock())
    disconnect = AsyncMock()
    monkeypatch.setattr(backend.ws_manager, "disconnect", disconnect)
    monkeypatch.setattr(backend, "WS_SESSION_RECHECK_SECONDS", 0.01)
    async def idle():
        await asyncio.sleep(1)
        return ""
    ws = SimpleNamespace(accept=AsyncMock(), send_text=AsyncMock(), close=AsyncMock(),
                         receive_text=AsyncMock(side_effect=idle))

    asyncio.run(backend.websocket_chat(ws, token="old-token", device_id="old-web", platform="web"))

    ws.close.assert_awaited_once_with(code=4001, reason="session_replaced")
    disconnect.assert_awaited_once_with(ws, 7)


def _session_db():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from database_models import Base
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _add_session(db, user_id, device_id, platform):
    row = backend.UserSession(
        user_id=user_id, session_token=f"tok-{device_id}", session_type="mobile",
        device_id=device_id, platform=platform, is_active=True,
        expires_at=datetime.now(timezone.utc) + timedelta(days=1),
    )
    db.add(row)
    db.commit()
    return row


def test_desktop_sign_in_signs_out_other_desktops_but_not_phone(monkeypatch):
    db = _session_db()
    disconnect = AsyncMock(return_value=1)
    monkeypatch.setattr(backend.ws_manager, "disconnect_devices", disconnect)
    desk_a = _add_session(db, 7, "desk-a", "desktop")
    browser = _add_session(db, 7, "browser", "web")
    phone = _add_session(db, 7, "phone", "android")
    other_user = _add_session(db, 8, "desk-x", "desktop")
    desk_b = _add_session(db, 7, "desk-b", "desktop")

    assert asyncio.run(backend._sign_out_other_desktops(db, desk_b)) == 2

    for row in (desk_a, browser, phone, other_user, desk_b):
        db.refresh(row)
    assert not desk_a.is_active and desk_a.logout_reason == "replaced"
    assert not browser.is_active
    assert phone.is_active and other_user.is_active and desk_b.is_active
    disconnect.assert_awaited_once_with(7, {"desk-a", "browser"})


def test_phone_sign_in_leaves_desktop_signed_in(monkeypatch):
    db = _session_db()
    monkeypatch.setattr(backend.ws_manager, "disconnect_devices", AsyncMock())
    desk = _add_session(db, 7, "desk-a", "desktop")
    phone = _add_session(db, 7, "phone", "ios")
    assert asyncio.run(backend._sign_out_other_desktops(db, phone)) == 0
    db.refresh(desk)
    assert desk.is_active
