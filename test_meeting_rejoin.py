"""A participant who leaves a scheduled meeting can come back in."""

import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import fastapi_mobile_backend_postgresql as backend
from database_models import Base, ConferenceParticipant, ConferenceSession, Meeting, User


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def setup(db, monkeypatch):
    monkeypatch.setattr(backend.ws_manager, "send_to_user", AsyncMock())
    monkeypatch.setattr(backend, "_complete_live_recordings", AsyncMock())
    host = User(username="host", phone_number="+15550201", is_active=True)
    guest = User(username="guest", phone_number="+15550202", is_active=True)
    db.add_all([host, guest])
    db.commit()
    meeting = Meeting(
        title="Standup", creator_id=host.id, join_code="REJOIN01",
        scheduled_at=datetime.now(timezone.utc) - timedelta(minutes=5), duration_minutes=60,
        waiting_room_enabled=False, status="scheduled",
    )
    db.add(meeting)
    db.commit()
    return host, guest, meeting


def _join(db, user, code="REJOIN01"):
    return asyncio.run(backend.join_meeting_by_code(
        backend.MeetingJoinRequest(join_code=code), current_user=user, db=db))


def _leave(db, user, conf_id):
    asyncio.run(backend.conference_leave(conf_id, BackgroundTasks(), current_user=user, db=db))


def _row(db, conf_id, user):
    return backend._latest_conference_row(db, conf_id, user.id)


def test_guest_rejoins_after_leaving(db, setup):
    host, guest, _ = setup
    conf_id = _join(db, host)["conference_id"]
    _join(db, guest)

    _leave(db, guest, conf_id)
    assert db.query(ConferenceSession).get(conf_id).is_active  # host still there
    assert not _row(db, conf_id, guest).is_active

    again = _join(db, guest)
    assert again["conference_id"] == conf_id and again["status"] == "admitted"
    row = _row(db, conf_id, guest)
    assert row.is_active and row.left_at is None


def test_meeting_stays_open_for_the_last_person(db, setup):
    host, guest, _ = setup
    conf_id = _join(db, host)["conference_id"]
    _join(db, guest)
    _leave(db, host, conf_id)
    assert db.query(ConferenceSession).get(conf_id).is_active
    # Host comes back too.
    _join(db, host)
    assert _row(db, conf_id, host).is_active


def test_empty_meeting_gets_a_new_room_on_rejoin(db, setup):
    host, guest, meeting = setup
    conf_id = _join(db, host)["conference_id"]
    _leave(db, host, conf_id)
    assert not db.query(ConferenceSession).get(conf_id).is_active

    again = _join(db, guest)
    assert again["conference_id"] != conf_id
    db.refresh(meeting)
    assert meeting.conference_id == again["conference_id"]
    assert db.query(ConferenceSession).get(again["conference_id"]).is_active


def test_reinvited_participant_can_accept_after_leaving(db, setup, monkeypatch):
    host, guest, _ = setup
    monkeypatch.setattr(backend, "REQUIRE_MASTER_TOKEN_FOR_CALLS", False)
    conf_id = _join(db, host)["conference_id"]
    _join(db, guest)
    _leave(db, guest, conf_id)

    # Host re-invites: the old row is reused, not duplicated.
    prior = _row(db, conf_id, guest)
    prior.is_active, prior.left_at = False, None
    db.commit()
    asyncio.run(backend.conference_accept(conf_id, {}, current_user=guest, db=db))
    rows = db.query(ConferenceParticipant).filter_by(conference_id=conf_id, user_id=guest.id).all()
    assert len(rows) == 1 and rows[0].is_active and rows[0].left_at is None
