"""Sign-in matches the username without caring about case (phone keyboards
capitalise the first letter), and trims stray spaces."""
import fastapi_mobile_backend_postgresql as backend
from database_models import User


def _db():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    User.__table__.create(engine)
    return sessionmaker(bind=engine)()


def test_capitalised_and_padded_username_signs_in(monkeypatch):
    db = _db()
    db.add(User(username="ada", phone_number="+1", is_active=True, password_hash=backend.hash_password("tok-123")))
    db.commit()
    monkeypatch.setattr(backend.AuditService, "log_event", lambda *a, **k: None)
    for typed in ("ada", "Ada", "ADA", " Ada "):
        assert backend.AdminService.authenticate_user(db, typed, "tok-123") is not None, typed
    assert backend.AdminService.authenticate_user(db, "Ada", "wrong") is None


def test_exact_mixed_case_username_wins(monkeypatch):
    db = _db()
    db.add(User(username="Bob", phone_number="+2", is_active=True, password_hash=backend.hash_password("b1")))
    db.add(User(username="bob", phone_number="+3", is_active=True, password_hash=backend.hash_password("b2")))
    db.commit()
    monkeypatch.setattr(backend.AuditService, "log_event", lambda *a, **k: None)
    assert backend.AdminService.authenticate_user(db, "Bob", "b1").phone_number == "+2"
    assert backend.AdminService.authenticate_user(db, "bob", "b2").phone_number == "+3"
