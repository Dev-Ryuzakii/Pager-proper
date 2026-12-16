"""Cover-story engine (decoy_story.py): coherence, no repeats, metadata-only
prompts, LLM fallback, and send-time media decoys served identically.

Engine tests drive decoy_story directly with simulated conversation state.
API tests run the real app on in-memory SQLite with login replaced by a token
that is the username (same approach as test_org_guests.py). No network: stock
search is stubbed or disabled with DECOY_STORY_OFFLINE.
"""

import io
import json
import os
import re
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import decoy_conversation
import decoy_scenarios
import decoy_story
import fake_text_generator as ftg
import fastapi_mobile_backend_postgresql as backend
from database_models import Base, Group, GroupMember, Media, Message, Organization, User

ALL_VENDORS = {v for s in decoy_scenarios.SCENARIOS for v in s["vendors"]}


# ── Engine helpers ────────────────────────────────────────────────────────────

@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()
    engine.dispose()


def _meta(conv_key="dm:1:2", deps=("Operations", "Finance"), forbidden=("Adaeze Okoro", "adaeze", "Kelechi Real")):
    return {
        "conv_key": conv_key, "is_group": False,
        "participants": [{"id": i + 1, "department": d} for i, d in enumerate(deps)],
        "forbidden": list(forbidden), "history": [], "used_extra": [],
    }


class Chat:
    """A simulated conversation: alternating senders, a few turns a day."""

    def __init__(self, db, meta, start=datetime(2026, 11, 2, 9, 0)):
        self.db, self.meta, self.start = db, meta, start
        self.lines, self.used, self.history = [], [], []
        self.by_day = {}

    def run(self, days, per_day, llm=None, sender_pattern=(1, 2, 2, 1, 2, 1, 1, 2)):
        for d in range(days):
            now = self.start + timedelta(days=d)
            today = []
            for t in range(per_day):
                sender = sender_pattern[(t + d) % len(sender_pattern)]
                ctx = {
                    "story": {"conv_key": self.meta["conv_key"], "day_index": d, "today_senders": list(today),
                              "sender": sender, "used": list(self.used), "is_group": False},
                    "story_meta": {**self.meta, "history": list(self.history[-10:])},
                }
                turn = decoy_story.story_turn(self.db, ctx, now=now + timedelta(minutes=7 * t), llm=llm)
                self.db.commit()
                self.lines.append(turn["text"])
                self.used.insert(0, turn["text"])
                self.history.append((sender, turn["text"]))
                self.by_day.setdefault(d, []).append(turn)
                today.append(sender)
        return self


# ── Coherence ─────────────────────────────────────────────────────────────────

def test_one_story_per_conversation_and_every_line_agrees_with_the_ledger(db):
    chat = Chat(db, _meta()).run(days=12, per_day=10)
    stories = db.query(decoy_story.DecoyStory).all()
    assert len(stories) == 1
    facts = stories[0].facts
    other_vendors = ALL_VENDORS - {facts["vendor"]}
    text = "\n".join(chat.lines)
    assert facts["vendor"] in text
    for vendor in other_vendors:
        assert vendor not in text, f"another story's vendor leaked in: {vendor}"
    amounts = set(re.findall(r"NGN [\d,]+", text))
    assert amounts <= {f"NGN {facts['amount']:,}"}, amounts
    for ref in re.findall(r"PO-\d+", text):
        assert ref == facts["ref"]
    for inv in re.findall(r"INV-\d+-\d+", text):
        assert inv == facts["invoice"]
    # The scenario never changes and every line is work talk.
    for line in chat.lines:
        assert not ftg._BANNED.search(line), line


def test_storyline_continues_across_days_instead_of_restarting(db):
    chat = Chat(db, _meta()).run(days=4, per_day=6)
    story = db.query(decoy_story.DecoyStory).one()
    scenario = decoy_scenarios.BY_KEY[story.scenario_key]
    openers = [decoy_conversation._norm(t["turns"][0]) for t in scenario["threads"]]
    # Day 1 opens the scenario's first thread; later days pick up further on.
    first_lines = [chat.by_day[d][0]["text"] for d in range(4)]
    assert story.thread["days"] == 3
    assert story.thread["offset"] > 0
    assert len({decoy_conversation._norm(l) for l in first_lines}) == 4
    assert any(o.split()[-1] in decoy_conversation._norm(first_lines[0]) for o in openers)
    # Later days open with a continuation greeting, not a cold start.
    assert any(re.match(r"(Following up|Picking this back up|Morning|Good morning|Hi|Hey|Quick one)", l)
               for l in first_lines[1:])


def test_scenario_follows_departments(db):
    it = decoy_story.get_or_create_story(db, _meta("dm:7:8", ("IT", "Engineering")))
    fin = decoy_story.get_or_create_story(db, _meta("dm:9:10", ("Finance", "Accounts")))
    assert it.scenario_key in ("laptop_refresh", "website_relaunch")
    assert fin.scenario_key in ("quarter_close",)
    assert set(it.cast) == {"1", "2"}
    assert all(role.split()[-1] in decoy_scenarios.ROLE_TITLES for role in it.cast.values())


def test_no_duplicate_lines_over_thousands_of_turns(db):
    chat = Chat(db, _meta("group:42", ("Operations", "Finance", "IT"))).run(days=200, per_day=15)
    norm = [decoy_conversation._norm(l) for l in chat.lines]
    assert len(norm) == 3000
    assert len(set(norm)) == len(norm)


def test_ledger_never_uses_a_real_name_for_the_contact(db):
    forbidden = [f"{f} {l}" for f in decoy_scenarios.FIRST_NAMES[:-1] for l in decoy_scenarios.LAST_NAMES[:3]]
    story = decoy_story.get_or_create_story(db, _meta("dm:3:4", forbidden=forbidden))
    assert not decoy_story.mentions_real_name(story.facts["contact"], forbidden)


# ── LLM path ─────────────────────────────────────────────────────────────────

def test_llm_json_is_used_validated_and_new_facts_recorded(db):
    prompts = []

    lines = ["Crates for the move are labelled and stacked by the lift",
             "Good, facilities booked the service lift for us",
             "Great, the vendor team can start loading after that"]

    def llm(prompt, timeout):
        prompts.append(prompt)
        n = len(prompts)
        return {"text": lines[n - 1], "attachment": None, "new_facts": {"lift_booking": f"{n} pm"}}

    chat = Chat(db, _meta()).run(days=1, per_day=3, llm=llm)
    assert all(t["source"] == "llm" for t in chat.by_day[0])
    story = db.query(decoy_story.DecoyStory).one()
    assert story.facts["extra"]["lift_booking"] == "3 pm"
    # Facts and earlier decoys reach the next prompt.
    assert story.facts["vendor"] in prompts[-1]
    assert chat.lines[0] in prompts[-1]


def test_llm_failures_repeats_and_real_names_fall_back_to_the_script(db, monkeypatch):
    monkeypatch.setenv("DECOY_STORY_LLM_TRIES", "4")
    replies = iter([
        None,                                                      # Ollama down / bad JSON
        {"text": "Adaeze can you check the vendor invoice"},       # real name
        {"text": "Let's grab dinner after the project review"},    # off limits
        {"text": "<think>hmm</think>"},                            # junk
    ])
    chat = Chat(db, _meta()).run(days=1, per_day=1, llm=lambda p, t: next(replies, None))
    turn = chat.by_day[0][0]
    assert turn["source"] == "script"
    assert "Adaeze" not in turn["text"]

    # A line the chat already showed is a repeat and is refused too.
    repeat = Chat(db, _meta("dm:5:6"))
    repeat.used = ["The vendor invoice is approved"]
    repeat.run(days=1, per_day=1, llm=lambda p, t: {"text": "The vendor invoice is approved"})
    assert repeat.by_day[0][0]["source"] == "script"


def test_validator_rules():
    facts = {"vendor": "Bluepeak Logistics", "items": [["Packing crates", "crate", 4500, 10]]}
    ok = dict(used=[], forbidden=["Kelechi Real", "secret org ltd"], facts=facts, first_of_day=False)
    assert decoy_story.validate_line("Bluepeak sent the crate count", **ok)
    assert decoy_story.validate_line("Kelechi sent the crate count", **ok) is None
    assert decoy_story.validate_line("Secret Org Ltd sent the crate count", **ok) is None
    assert decoy_story.validate_line("Morning, the report is ready", **ok) is None  # mid-day greeting
    assert decoy_story.validate_line("Lovely weather outside", **ok) is None        # not work
    att = decoy_story._validate_attachment(
        {"kind": "photo", "scene": "smiling people at a desk", "keywords": ["office boxes", "portrait woman", "BAD!!"]},
        "photo", [])
    assert att == {"kind": "photo", "keywords": ["office boxes"]}


# ── Backend helpers ───────────────────────────────────────────────────────────

@pytest.fixture
def api(monkeypatch, tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    async def fake_token_user(db, token):
        user = db.query(User).filter(User.username == token).first()
        if not user:
            from fastapi import HTTPException
            raise HTTPException(status_code=401, detail="no user")
        return user

    async def fake_send(user_id, payload):
        return True

    async def no_push(*a, **k):
        return None

    monkeypatch.setattr(backend, "_user_for_session_token", fake_token_user)
    monkeypatch.setattr(backend.ws_manager, "send_to_user", fake_send)
    monkeypatch.setattr(backend, "push_to_user", no_push)
    monkeypatch.setattr(backend, "UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(backend, "DECOY_CACHE_DIR", str(tmp_path / "decoy_cache"))
    os.makedirs(tmp_path / "uploads", exist_ok=True)
    backend.app.dependency_overrides[backend.get_database_session] = get_db
    monkeypatch.setattr(decoy_story, "SYNC", True)
    monkeypatch.setattr(decoy_story, "_session_factory", Session)
    monkeypatch.setattr(decoy_story, "_out_dir", str(tmp_path / "decoy_cache" / "story"))
    monkeypatch.setenv("DECOY_STORY_OFFLINE", "1")
    monkeypatch.setenv("DECOY_LLM", "0")

    s = Session()
    s.add(Organization(id=1, name="Secret Org Ltd", slug="secret", contact_name="A", contact_email="a@x.test"))
    people = [("adaeze", "Adaeze Okoro", "Operations"), ("kelechi", "Kelechi Real", "Finance"),
              ("musa", "Musa Third", "IT"), ("outsider", "Out Sider", "Sales")]
    for i, (name, full, dept) in enumerate(people):
        s.add(User(username=name, full_name=full, department=dept, phone_number=f"+1555100{i}",
                   organization_id=1, is_active=True))
    s.flush()
    ids = {u.username: u.id for u in s.query(User).all()}
    group = Group(name="Ops room", created_by=ids["adaeze"], organization_id=1, kind="group")
    s.add(group)
    s.flush()
    for name in ("adaeze", "kelechi", "musa"):
        s.add(GroupMember(group_id=group.id, user_id=ids[name], role="member"))
    s.commit()
    group_id = group.id
    s.close()

    client = TestClient(backend.app)

    class Env:
        pass

    e = Env()
    e.Session, e.ids, e.group_id, e.tmp = Session, ids, group_id, tmp_path
    e.call = lambda method, path, who, **kw: client.request(
        method, path, headers={"Authorization": f"Bearer {who}", **kw.pop("headers", {})}, **kw)
    yield e
    backend.app.dependency_overrides.pop(backend.get_database_session, None)


def _jpeg(color=(200, 30, 30)):
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color).save(buf, format="JPEG")
    return buf.getvalue()


def _upload(api, who, to, data, content_type, filename, group=False, **form):
    files = {"file": (filename, data, content_type)}
    if group:
        r = api.call("POST", "/media/upload_raw_group", who, files=files,
                     data={"group_id": str(api.group_id), "content_type": content_type, **form})
    else:
        r = api.call("POST", "/media/upload_raw", who, files=files,
                     data={"username": to, "content_type": content_type, **form})
    assert r.status_code == 200, r.text
    return r.json()["media_id"]


def _send_text(api, sender, recipient, cipher):
    s = api.Session()
    try:
        msg = backend.MessageService.send_message_by_username(
            s, api.ids[sender], recipient, cipher, encrypted_key="k", iv="i")
        return str(msg.decoy_content)
    finally:
        s.close()


# ── Metadata-only prompts ─────────────────────────────────────────────────────

def test_prompts_never_contain_real_content_or_names(api, monkeypatch):
    prompts = []

    def fake_llm(prompt, timeout):
        prompts.append(prompt)
        return None  # forces the scripted fallback after recording the prompt

    monkeypatch.setenv("DECOY_LLM", "1")
    monkeypatch.setattr(decoy_story, "_llm_json", fake_llm)
    decoys = []
    for i in range(6):
        sender, recipient = ("adaeze", "kelechi") if i % 2 == 0 else ("kelechi", "adaeze")
        decoys.append(_send_text(api, sender, recipient, f"TOP-SECRET-CIPHERTEXT-{i}" * 20))
    assert prompts, "the LLM was never asked"
    secrets = ["TOP-SECRET-CIPHERTEXT", "adaeze", "Adaeze", "Okoro", "kelechi", "Kelechi", "Secret Org"]
    for prompt in prompts:
        for secret in secrets:
            assert secret not in prompt, f"{secret!r} reached the prompt"
    for decoy in decoys:
        assert not decoy_story.mentions_real_name(decoy, ["Adaeze Okoro", "Kelechi Real", "Secret Org Ltd"])
    # Earlier decoys (fictional) do reach later prompts, so the LLM can follow on.
    assert decoys[0] in prompts[-1]


def test_text_messages_follow_one_story_in_the_real_send_path(api):
    lines = [_send_text(api, *(("adaeze", "kelechi") if i % 2 == 0 else ("kelechi", "adaeze")), f"c{i}" * 30)
             for i in range(8)]
    s = api.Session()
    story = s.query(decoy_story.DecoyStory).one()
    assert story.conv_key == f"dm:{min(api.ids['adaeze'], api.ids['kelechi'])}:{max(api.ids['adaeze'], api.ids['kelechi'])}"
    assert story.turns == 8
    assert len(set(lines)) == 8
    for vendor in ALL_VENDORS - {story.facts["vendor"]}:
        assert all(vendor not in l for l in lines)
    s.close()


# ── Send-time media decoys ────────────────────────────────────────────────────

def test_photo_decoy_is_built_at_send_time_and_identical_for_every_viewer(api):
    media_id = _upload(api, "adaeze", "kelechi", _jpeg(), "image/jpeg", "site.jpg")
    s = api.Session()
    row = s.query(decoy_story.MessageDecoy).filter_by(media_id=media_id).one()
    assert row.status == "ready" and row.mime == "image/jpeg"
    stored = open(row.file_path, "rb").read()
    s.close()

    a = api.call("GET", f"/media/decoy-image/{media_id}", "adaeze")
    b = api.call("GET", f"/media/decoy-image/{media_id}", "kelechi")
    assert a.status_code == b.status_code == 200
    assert a.headers["content-type"] == "image/jpeg"
    assert a.content == b.content == stored
    assert api.call("GET", f"/media/decoy-image/{media_id}", "musa").status_code == 403


def test_group_document_decoy_carries_the_story_facts(api):
    _ = [_send_text(api, "adaeze", "kelechi", "x" * 40)]  # unrelated DM story
    media_id = _upload(api, "adaeze", None, b"%PDF-1.4 real secret document" * 50, "application/pdf",
                       "q3.pdf", group=True, decoy_kind="invoice")
    views = [api.call("GET", f"/media/decoy-file/{media_id}", who) for who in ("adaeze", "kelechi", "musa")]
    assert all(v.status_code == 200 and v.headers["content-type"] == "application/pdf" for v in views)
    assert views[0].content == views[1].content == views[2].content
    s = api.Session()
    story = s.query(decoy_story.DecoyStory).filter_by(conv_key=f"group:{api.group_id}").one()
    f = story.facts
    pdf = views[0].content.decode("latin-1")
    assert f["vendor"] in pdf and f["invoice"] in pdf and f"{f['amount']:,}" in pdf and f["ref"] in pdf
    assert "real secret document" not in pdf
    # The chat now knows the invoice was shared, so the next line can refer to it.
    assert any(x["kind"] == "invoice" for x in f["shared"])
    s.close()


def test_video_decoy_is_real_mp4_with_a_matching_still(api, monkeypatch):
    import decoy_web_media
    monkeypatch.delenv("DECOY_STORY_OFFLINE", raising=False)
    calls = []

    def fake_video(seed=None, terms=None):
        calls.append(terms)
        return b"\x00\x00\x00\x18ftypmp42" + b"0" * 20000, _jpeg((10, 120, 200))

    monkeypatch.setattr(decoy_web_media, "fetch_web_decoy_video", fake_video)
    media_id = _upload(api, "adaeze", "kelechi", b"real video bytes" * 100, "video/mp4", "clip.mp4")
    story_terms = {t for sc in decoy_scenarios.SCENARIOS for t in sc["video_terms"] + sc["photo_terms"]}
    assert calls and set(calls[0]) <= story_terms  # only fictional story keywords searched

    v1 = api.call("GET", f"/media/decoy-video/{media_id}", "kelechi")
    v2 = api.call("GET", f"/media/decoy-video/{media_id}", "adaeze")
    assert v1.status_code == 200 and v1.headers["content-type"] == "video/mp4" and v1.content == v2.content
    still = api.call("GET", f"/media/decoy-image/{media_id}", "kelechi")
    assert still.headers["content-type"] == "image/jpeg"
    assert Image.open(io.BytesIO(still.content)).getpixel((5, 5))[2] > 150  # the poster, not a template
    negotiated = api.call("GET", f"/media/decoy-image/{media_id}", "kelechi", headers={"Accept": "video/mp4"})
    assert negotiated.headers["content-type"] == "video/mp4"


def test_video_without_a_clip_falls_back_to_a_photo(api):
    media_id = _upload(api, "adaeze", "kelechi", b"real video bytes" * 100, "video/mp4", "clip.mp4")
    assert api.call("GET", f"/media/decoy-video/{media_id}", "kelechi").status_code == 404
    still = api.call("GET", f"/media/decoy-image/{media_id}", "kelechi")
    assert still.status_code == 200 and still.headers["content-type"] == "image/jpeg"


def test_voice_note_speaks_the_story_line_for_every_listener(api, monkeypatch):
    sample = api.tmp / "enrolled.wav"
    sample.write_bytes(b"RIFF....WAVEfmt " + b"0" * 2000)
    s = api.Session()
    s.query(User).filter_by(username="adaeze").update({"voice_identity_path": str(sample)})
    s.commit()
    s.close()
    spoken = []

    def fake_voice(source, out, seed=None, target_duration=None, text=None):
        spoken.append(text)
        with open(out, "wb") as fh:
            fh.write(f"audio:{text}".encode())
        return True

    monkeypatch.setattr(backend, "generate_voice_decoy", fake_voice)
    media_id = _upload(api, "adaeze", "kelechi", b"opus" * 3000, "audio/ogg", "note.ogg")
    r1 = api.call("GET", f"/media/decoy-voice/{media_id}", "kelechi")
    r2 = api.call("GET", f"/media/decoy-voice/{media_id}", "adaeze")
    assert r1.status_code == 200 and r1.content == r2.content
    assert len(spoken) == 1 and spoken[0]
    s = api.Session()
    row = s.query(decoy_story.MessageDecoy).filter_by(media_id=media_id).one()
    assert row.kind == "voice" and row.text == spoken[0]
    assert not decoy_story.mentions_real_name(row.text, ["Adaeze Okoro", "Kelechi Real", "Secret Org Ltd"])
    s.close()


def test_old_messages_without_a_stored_decoy_are_still_served(api, monkeypatch):
    monkeypatch.setattr(backend, "fetch_web_decoy_image", lambda **kw: None)
    s = api.Session()
    msg = Message(sender_id=api.ids["adaeze"], recipient_id=api.ids["kelechi"], encrypted_content="old.jpg",
                  content_type="media/raw")
    s.add(msg)
    s.flush()
    for mid, ctype in (("old-photo.jpg", "image/jpeg"), ("old-doc.pdf", "application/pdf")):
        path = api.tmp / "uploads" / mid
        path.write_bytes(b"x" * 500)
        s.add(Media(media_id=mid, filename=mid, file_size=500, media_type="raw", content_type=ctype,
                    encrypted_file_path=str(path), message_id=msg.id, sender_id=api.ids["adaeze"],
                    recipient_id=api.ids["kelechi"]))
    s.commit()
    s.close()
    img = api.call("GET", "/media/decoy-image/old-photo.jpg", "kelechi")
    assert img.status_code == 200 and img.headers["content-type"] == "image/jpeg"
    assert api.call("GET", "/media/decoy-image/old-photo.jpg", "adaeze").content == img.content
    doc = api.call("GET", "/media/decoy-file/old-doc.pdf", "kelechi")
    assert doc.status_code == 200 and doc.content.startswith(b"%PDF")
    assert api.call("GET", "/media/decoy-video/old-photo.jpg", "kelechi").status_code == 404


def test_pending_decoy_is_built_once_on_first_view(api, monkeypatch):
    monkeypatch.setattr(decoy_story, "schedule_build", lambda media_id: None)  # worker never ran
    media_id = _upload(api, "adaeze", "kelechi", _jpeg(), "image/jpeg", "a.jpg", decoy_kind="receipt")
    s = api.Session()
    assert s.query(decoy_story.MessageDecoy).filter_by(media_id=media_id).one().status == "pending"
    s.close()
    first = api.call("GET", f"/media/decoy-image/{media_id}", "kelechi")
    second = api.call("GET", f"/media/decoy-image/{media_id}", "adaeze")
    assert first.status_code == 200 and first.content == second.content
    s = api.Session()
    row = s.query(decoy_story.MessageDecoy).filter_by(media_id=media_id).one()
    assert row.status == "ready" and row.kind == "receipt"
    s.close()


def test_upload_survives_a_broken_story_engine(api, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("story engine down")

    monkeypatch.setattr(decoy_story, "plan_media", boom)
    media_id = _upload(api, "adaeze", "kelechi", _jpeg(), "image/jpeg", "a.jpg")
    monkeypatch.setattr(backend, "fetch_web_decoy_image", lambda **kw: None)
    assert api.call("GET", f"/media/decoy-image/{media_id}", "kelechi").status_code == 200


# ── Migration ────────────────────────────────────────────────────────────────

def test_migration_is_idempotent(tmp_path):
    import migrate_add_decoy_story
    url = f"sqlite:///{tmp_path / 'm.db'}"
    migrate_add_decoy_story.migrate(url)
    migrate_add_decoy_story.migrate(url)
    tables = set(inspect(create_engine(url)).get_table_names())
    assert {"decoy_stories", "message_decoys"} <= tables


def test_validator_accepts_natural_story_replies_and_refuses_drift():
    facts = {"vendor": "Bluepeak Logistics", "items": [["Packing crates", "crate", 4500, 10]]}
    ok = dict(used=[], forbidden=[], facts=facts, first_of_day=False, scenario_key="office_move")
    assert decoy_story.validate_line("Good, facilities booked the service lift for us", **ok)
    assert decoy_story.validate_line("The football match yesterday was great", **ok) is None


def test_day_opener_keeps_proper_names_capitalised():
    story = {"threads": [{"turns": ["{contact} sent the quote", "Thanks"], "extra": ["ok"]}],
             "vars": {"contact": "Kunle Danjuma", "vendor": "Harbour Point Removals"}, "docs": ["the plan"]}
    line = decoy_conversation.next_line("dm:x", 1, [], 1, story=story)
    assert "Kunle Danjuma sent the quote" in line and line != "Kunle Danjuma sent the quote"
