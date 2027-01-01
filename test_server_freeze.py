"""Two faults that only showed on a live server: requests racing to add an
organization's built-in roles, and the recording sweep after a start without a database."""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import fastapi_mobile_backend_postgresql as backend
from database_models import Base, Organization
from org_roles import BUILTIN_ROLES, OrgRole, ensure_builtin_roles


@pytest.fixture
def Session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/t.db", connect_args={"timeout": 0.2})
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False)
    engine.dispose()


def _org(db):
    org = Organization(name="Acme", slug="acme", contact_name="A", contact_email="a@acme.test")
    db.add(org)
    db.flush()
    return org.id


def test_second_request_does_not_wait_for_the_first(Session):
    with Session() as db:
        org_id = _org(db)
        db.commit()
    with Session() as first, Session() as second:
        ensure_builtin_roles(first, org_id)  # a read: never commits
        assert set(ensure_builtin_roles(second, org_id)) == set(BUILTIN_ROLES)
    with Session() as db:
        assert db.query(OrgRole).filter(OrgRole.organization_id == org_id).count() == len(BUILTIN_ROLES)


def test_only_the_missing_roles_are_added(Session):
    with Session() as db:
        org_id = _org(db)
        db.add(OrgRole(organization_id=org_id, key="member", name="Crew", permissions=[], is_builtin=True, is_default=True))
        db.commit()
        roles = ensure_builtin_roles(db, org_id)
        assert set(roles) == set(BUILTIN_ROLES)
        assert roles["member"].name == "Crew"


def test_background_jobs_do_not_depend_on_startup_imports():
    # A name imported inside lifespan is unset in every job when the database
    # was unreachable at startup, because that branch is skipped.
    assert "MeetingRecording" not in backend.lifespan.__wrapped__.__code__.co_cellvars
