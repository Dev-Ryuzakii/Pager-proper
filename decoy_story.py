"""
Cover-story engine for decoys (phase 1).

Every conversation — a direct pair, a group or a meeting chat — gets ONE
ordinary workplace storyline (decoy_scenarios.py) and a facts ledger: the
vendor, the vendor's contact, the PO and invoice numbers, the amount, the
items, the due date. Every decoy in that conversation is drawn from it:

  * text lines come from the local LLM when it is configured (Ollama,
    DECOY_LLM=1) as structured JSON, validated, and otherwise from the
    scripted storyline in decoy_conversation.py pinned to the ledger;
  * photos, videos, receipts, whiteboards, screenshots, documents and voice
    notes are planned from the same story at SEND time and built in the
    background, then stored per message so every device and every viewer gets
    the identical decoy.

Messages are end-to-end encrypted. Nothing real ever reaches this module: it
works from metadata only (who sent it, what type of message, roughly how long,
what time of day). The LLM prompt contains only the fictional scenario, the
fictional ledger, role labels and earlier decoys — never message content,
never a person's real name, never the organisation's name. Real names are
passed in separately and used only to REJECT output that contains them.

Phases 2-3 (local GPU image/video generation, a proper job queue, per-person
style) are out of scope here; see the PR description.
"""

import hashlib
import json
import logging
import os
import random
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from sqlalchemy import JSON, Column, DateTime, Integer, String, Text, func
from sqlalchemy.exc import IntegrityError

import decoy_conversation
import decoy_scenarios as scenarios
import fake_text_generator as ftg
from database_models import Base

logger = logging.getLogger(__name__)


# ── Tables ────────────────────────────────────────────────────────────────────

class DecoyStory(Base):
    """One cover story per conversation."""
    __tablename__ = "decoy_stories"

    id = Column(Integer, primary_key=True)
    conv_key = Column(String(64), unique=True, nullable=False, index=True)  # dm:1:2 / group:7 / conf:3
    scenario_key = Column(String(40), nullable=False)
    scenario = Column(Text, nullable=False)          # one-line summary, fictional
    cast = Column(JSON, nullable=False, default=dict)    # {"<user_id>": "Finance lead"}
    facts = Column(JSON, nullable=False, default=dict)   # the ledger
    thread = Column(JSON, nullable=False, default=dict)  # {"day", "offset", "last", "days"}
    turns = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())


class MessageDecoy(Base):
    """
    The decoy built for one message at send time. Served as-is by the
    /media/decoy-* routes so every viewer sees the same thing.
    """
    __tablename__ = "message_decoys"

    id = Column(Integer, primary_key=True)
    # No foreign keys: message cleanup hard-deletes messages and media rows,
    # and a decoy row must never block that.
    message_id = Column(Integer, nullable=False, index=True)
    media_id = Column(String(255), unique=True, nullable=True, index=True)
    conv_key = Column(String(64), nullable=False, index=True)
    kind = Column(String(20), nullable=False)        # photo/whiteboard/receipt/screenshot/meme/video/document/voice
    plan = Column(JSON, nullable=False, default=dict)
    text = Column(Text, nullable=True)               # caption, or the spoken line of a voice note
    file_path = Column(String(512), nullable=True)
    poster_path = Column(String(512), nullable=True)  # JPEG still for a video
    mime = Column(String(80), nullable=True)
    status = Column(String(12), nullable=False, default="pending")  # pending/ready/failed
    error = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=func.now())
    ready_at = Column(DateTime, nullable=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _cfg(name: str, default: str) -> str:
    return os.getenv(name, default)


def _on(name: str, default: str = "0") -> bool:
    return _cfg(name, default).lower() in {"1", "true", "yes", "on"}


def _seed(*parts: Any) -> int:
    raw = "|".join(str(p) for p in parts).encode()
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")


def _rng(*parts: Any) -> random.Random:
    return random.Random(_seed(*parts))


def _money(amount: int) -> str:
    return f"NGN {int(amount):,}"


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


def _name_tokens(names: Iterable[str]) -> List[str]:
    """Every real name and name part worth refusing (3+ letters)."""
    out = set()
    for raw in names or ():
        raw = str(raw or "").strip()
        if not raw:
            continue
        if len(raw) >= 3:
            out.add(raw.lower())
        for part in re.split(r"[\s._\-@]+", raw):
            if len(part) >= 3 and not part.isdigit():
                out.add(part.lower())
    return sorted(out)


def mentions_real_name(text: str, forbidden: Iterable[str]) -> bool:
    low = f" {_norm(text)} "
    for name in _name_tokens(forbidden):
        if f" {_norm(name)} " in low:
            return True
    return False


# ── Story creation ────────────────────────────────────────────────────────────

def _pick_scenario(conv_key: str, departments: Sequence[str]) -> Dict[str, Any]:
    """A scenario that suits the participants' departments, stable per conversation."""
    deps = [str(d or "").lower() for d in departments if d]
    preferred = [
        s for s in scenarios.SCENARIOS
        if any(any(k == d or k in d.split() or (len(k) > 3 and k in d) for d in deps) for k in s["departments"])
    ]
    pool = preferred or scenarios.SCENARIOS
    return _rng(conv_key, "scenario").choice(pool)


def _role_for(department: Optional[str], scenario: Mapping[str, Any], rng: random.Random) -> str:
    dep = str(department or "").lower()
    label = None
    for keys, name in scenarios.ROLE_BY_DEPARTMENT:
        if any(k == dep or k in dep.split() or (len(k) > 2 and dep.startswith(k)) for k in keys):
            label = name
            break
    if label is None:
        label = rng.choice(scenario["teams"])
    return f"{label} {rng.choice(scenarios.ROLE_TITLES)}"


def _fictional_contact(rng: random.Random, forbidden: Iterable[str]) -> str:
    banned = set(_name_tokens(forbidden))
    firsts = [f for f in scenarios.FIRST_NAMES if f.lower() not in banned]
    lasts = [l for l in scenarios.LAST_NAMES if l.lower() not in banned]
    return f"{rng.choice(firsts or ['Alex'])} {rng.choice(lasts or ['Morgan'])}"


def build_ledger(conv_key: str, scenario: Mapping[str, Any], now: datetime,
                 forbidden: Iterable[str] = ()) -> Dict[str, Any]:
    """The facts every decoy in the conversation must agree with."""
    rng = _rng(conv_key, "ledger")
    vendor = rng.choice(scenario["vendors"])
    if mentions_real_name(vendor, forbidden):
        vendor = next((v for v in scenario["vendors"] if not mentions_real_name(v, forbidden)), vendor)
    place = rng.choice(scenario["places"])
    team = rng.choice(scenario["teams"])
    items = []
    for name, unit, price in rng.sample(scenario["items"], k=min(len(scenario["items"]), rng.randint(3, 4))):
        qty = rng.randint(2, 12) if price > 100000 else rng.randint(4, 40)
        items.append([name, unit, int(price), int(qty)])
    subtotal = sum(p * q for _, _, p, q in items)
    vat = round(subtotal * 0.075)
    due = now + timedelta(days=rng.randint(4, 12))
    while due.weekday() >= 5:
        due += timedelta(days=1)
    issued = now - timedelta(days=rng.randint(2, 6))
    lo, hi = scenario.get("count_range", [10, 40])
    facts = {
        "vendor": vendor,
        "contact": _fictional_contact(rng, forbidden),
        "place": place,
        "team": team,
        "project": scenario["project"].format(place=place),
        "ref": f"PO-{rng.randint(4100, 9899)}",
        "invoice": f"INV-{now.year}-{rng.randint(1000, 9999)}",
        "dn": f"DN-{rng.randint(10000, 99999)}",
        "items": items,
        "subtotal": int(subtotal),
        "amount": int(subtotal + vat),
        "count": rng.randint(lo, hi),
        "count_label": scenario.get("count_label", "items"),
        "issued": issued.strftime("%Y-%m-%d"),
        "due": due.strftime("%a %d %b"),
        "due_iso": due.strftime("%Y-%m-%d"),
        "due_day": due.strftime("%A"),
        "city": rng.choice(scenarios.CITIES),
        "extra": {},      # facts the LLM added (validated)
        "shared": [],     # attachments already shown: [{"kind", "label"}]
    }
    return facts


def _summary(scenario: Mapping[str, Any], facts: Mapping[str, Any]) -> str:
    return scenario["title"].format(team=facts["team"], place=facts["place"], vendor=facts["vendor"])


def get_or_create_story(db, meta: Mapping[str, Any], now: Optional[datetime] = None) -> DecoyStory:
    """Load the conversation's story, creating it (and casting newcomers) as needed."""
    now = now or datetime.utcnow()
    conv_key = str(meta["conv_key"])
    participants = list(meta.get("participants") or [])
    story = db.query(DecoyStory).filter(DecoyStory.conv_key == conv_key).first()
    if story is None:
        scenario = _pick_scenario(conv_key, [p.get("department") for p in participants])
        facts = build_ledger(conv_key, scenario, now, meta.get("forbidden") or ())
        story = DecoyStory(
            conv_key=conv_key, scenario_key=scenario["key"], scenario=_summary(scenario, facts),
            cast={}, facts=facts, thread={}, turns=0,
        )
        try:
            # Savepoint, so a concurrent first message in the same chat (unique
            # conv_key) cannot roll back the caller's own pending work.
            with db.begin_nested():
                db.add(story)
        except IntegrityError:
            story = db.query(DecoyStory).filter(DecoyStory.conv_key == conv_key).first()
    cast = dict(story.cast or {})
    scenario = scenarios.BY_KEY.get(story.scenario_key) or scenarios.SCENARIOS[0]
    changed = False
    for p in participants:
        uid = str(p.get("id"))
        if uid and uid not in cast:
            cast[uid] = _role_for(p.get("department"), scenario, _rng(conv_key, "role", uid))
            changed = True
    if changed:
        story.cast = cast
    return story


def _scenario(story: DecoyStory) -> Dict[str, Any]:
    return scenarios.BY_KEY.get(story.scenario_key) or scenarios.SCENARIOS[0]


def _story_view(story: DecoyStory, today: str) -> Dict[str, Any]:
    """What decoy_conversation needs: scenario threads, ledger vars, today's offset."""
    sc = _scenario(story)
    f = story.facts or {}
    th = dict(story.thread or {})
    if th.get("day") != today:
        # A new day carries on with the next thread instead of starting over.
        offset = int(th.get("last", -1)) + 1 if th.get("day") else 0
        days = int(th.get("days", 0)) + (1 if th.get("day") else 0)
    else:
        offset = int(th.get("offset", 0))
        days = int(th.get("days", 0))
    shared = [s for s in (f.get("shared") or []) if s.get("day") == today]
    return {
        "threads": sc["threads"],
        "docs": sc["docs"],
        "items": [it[0].lower() for it in f.get("items") or []],
        "thread_offset": offset,
        "days": days,
        "last_shared": shared[-1]["label"] if shared else None,
        "vars": {
            "vendor": f.get("vendor"), "contact": f.get("contact"), "place": f.get("place"),
            "project": f.get("project"), "ref": f.get("ref"), "invoice": f.get("invoice"),
            "amount": _money(f.get("amount") or 0), "count": f.get("count"),
            "due": f.get("due"), "due_day": f.get("due_day"), "team": f.get("team"),
        },
    }


def _advance(story: DecoyStory, today: str, view: Mapping[str, Any], thread_no: Optional[int]) -> None:
    th = dict(story.thread or {})
    th.update({"day": today, "offset": view["thread_offset"], "days": view["days"]})
    if thread_no is not None:
        th["last"] = max(int(thread_no), int(th.get("last", -1)) if th.get("day") == today else int(thread_no))
    story.thread = th
    story.turns = int(story.turns or 0) + 1


# ── LLM turn (structured JSON) ────────────────────────────────────────────────

_GREETING = re.compile(r"^(?:good\s+)?(?:morning|afternoon|hi|hey|hello)\b", re.I)
ATTACHMENT_KINDS = ("photo", "whiteboard", "receipt", "screenshot", "video", "document", "voice")


def _length_bucket(kind: str, length_hint: int) -> str:
    if kind == "voice":
        return "one or two spoken sentences"
    if length_hint and length_hint > 400:
        return "long (14 to 22 words)"
    if length_hint and length_hint < 120:
        return "short (4 to 9 words)"
    return "medium (8 to 15 words)"


def _time_bucket(now: datetime) -> str:
    h = now.hour
    if h < 12:
        return "morning"
    if h < 17:
        return "afternoon"
    return "end of the working day"


def build_prompt(story: DecoyStory, *, speaker_role: str, kind: str, length_hint: int,
                 now: datetime, history: Sequence[Tuple[str, str]], suggestion: Optional[str]) -> str:
    """
    The whole prompt, from the fictional story only. `history` is
    [(role_label, earlier decoy)], never real content.
    """
    f = story.facts or {}
    sc = _scenario(story)
    cast = sorted(set((story.cast or {}).values()))
    items = ", ".join(f"{q} x {n.lower()}" for n, _u, _p, q in f.get("items") or [])
    extra = "; ".join(f"{k}: {v}" for k, v in list((f.get("extra") or {}).items())[:12])
    lines = "\n".join(f"{r}: {t}" for r, t in list(history)[-10:]) or "(nothing yet today)"
    shared = ", ".join(s.get("label", "") for s in (f.get("shared") or [])[-4:]) or "nothing yet"
    att_rule = {
        "text": 'Set "attachment" to null.',
        "voice": 'This is a voice note: "text" is what the speaker says out loud. Set "attachment" to {"kind": "voice"}.',
    }.get(kind, (
        f'This message is a {kind} attachment. "text" is a short caption for it. '
        f'"attachment" is {{"kind": one of {", ".join(k for k in ATTACHMENT_KINDS if k not in ("voice",))}, '
        '"scene": what it shows in a few plain words (objects and places only, never people), '
        '"keywords": 2 or 3 short stock-photo search terms for that scene}.'
    ))
    return f"""You write the visible cover conversation for a workplace chat. Everything below is fictional.

Story: {story.scenario}
People in the chat (roles only): {", ".join(cast) or "two coworkers"}
Facts already established (reuse these exact values, never contradict them):
- vendor: {f.get('vendor')}; vendor contact: {f.get('contact')}
- project: {f.get('project')}; location: {f.get('place')}
- purchase order: {f.get('ref')}; invoice: {f.get('invoice')}; amount: {_money(f.get('amount') or 0)}
- items: {items}
- {f.get('count_label', 'items')}: {f.get('count')}; due: {f.get('due')}
- already shared in the chat: {shared}
{('- other: ' + extra) if extra else ''}
Conversation so far:
{lines}

Next message: from the {speaker_role}; type: {kind}; length: {_length_bucket(kind, length_hint)}; time: {_time_bucket(now)}.
Suggested next beat (you may reword it): {suggestion or 'continue the thread naturally'}

Rules:
- Continue the conversation: answer the last question or follow up on the same topic.
- Plain internal work chat about this story only. No greetings unless it is the first message today.
- Never repeat or closely copy an earlier message.
- Never use real names other than the vendor contact above; never mention romance, family, food, evenings or weekends.
- {att_rule}
- "new_facts": at most two new concrete details you introduced (for example a time or a quantity), as short strings; otherwise {{}}.

Return only JSON: {{"text": "...", "attachment": null, "new_facts": {{}}}}
"""


def _llm_json(prompt: str, timeout: float) -> Optional[Dict[str, Any]]:
    """One JSON-mode generation from the local Ollama. None on any failure."""
    try:
        import httpx
    except ImportError:
        return None
    payload = {
        "model": ftg._llm_model(),
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "think": False,
        "options": {"num_predict": 220, "num_ctx": 2048, "temperature": 0.8,
                    "num_thread": int(_cfg("DECOY_LLM_THREADS", "6"))},
    }
    try:
        limits = httpx.Timeout(connect=2.0, read=timeout, write=2.0, pool=2.0)
        with httpx.Client(timeout=limits) as client:
            res = client.post(ftg._llm_url(), json=payload)
            res.raise_for_status()
            raw = res.json().get("response", "")
    except Exception:
        return None
    raw = ftg._THINK_STRAY.sub(" ", ftg._THINK_BLOCK.sub(" ", str(raw)))
    try:
        data = json.loads(raw)
    except ValueError:
        m = re.search(r"\{.*\}", raw, re.S)
        if not m:
            return None
        try:
            data = json.loads(m.group(0))
        except ValueError:
            return None
    return data if isinstance(data, dict) else None


def validate_line(text: Any, *, used: Iterable[str], forbidden: Iterable[str],
                  facts: Mapping[str, Any], first_of_day: bool, kind: str = "text",
                  scenario_key: Optional[str] = None) -> Optional[str]:
    """Clean an LLM line or reject it (None). Real names, repeats, off-topic all fail."""
    if not isinstance(text, str):
        return None
    t = ftg._THINK_STRAY.sub(" ", ftg._THINK_BLOCK.sub(" ", text))
    t = re.sub(r"\s+", " ", t.replace("\n", " ")).strip().strip('"').strip("'").strip()
    t = re.sub(r"^(?:[A-Z][\w ]{0,30}):\s+", "", t)  # "Finance lead: ..." label
    limit = 220 if kind == "voice" else 160
    if not (6 <= len(t) <= limit) or len(t.split()) < 2:
        return None
    if ftg._BANNED.search(t) or "<" in t or "{" in t:
        return None
    if mentions_real_name(t, forbidden):
        return None
    if not first_of_day and _GREETING.match(t):
        return None
    story_words = {part for k in ("vendor", "contact", "place", "ref", "invoice", "project")
                   for part in _norm(facts.get(k) or "").split() if len(part) > 3}
    story_words |= {part for it in facts.get("items") or [] for part in _norm(it[0]).split() if len(part) > 3}
    story_words |= scenario_vocabulary(scenario_key)
    on_topic = bool(ftg._WORK_SIGNAL.search(t)) or bool(set(_norm(t).split()) & story_words)
    if not on_topic:
        return None
    n = _norm(t)
    seen = [_norm(u) for u in used if u]
    if n in seen:
        return None
    words = set(n.split())
    for s in seen[:200]:
        other = set(s.split())
        if words and other and len(words & other) / len(words | other) > 0.8:
            return None
    return t[:1].upper() + t[1:]


_VOCAB: Dict[str, frozenset] = {}


def scenario_vocabulary(key: Optional[str]) -> frozenset:
    """Words of 5+ letters the scenario itself uses: its threads, docs, items, board."""
    if not key or key not in scenarios.BY_KEY:
        return frozenset()
    if key not in _VOCAB:
        sc = scenarios.BY_KEY[key]
        text = [l for t in sc["threads"] for l in t["turns"] + t["extra"]]
        text += sc["docs"] + sc["photo_terms"] + sc["board"] + [i[0] for i in sc["items"]] + [sc["project"]]
        words = {w for line in text for w in _norm(re.sub(r"\{\w+\}", " ", line)).split() if len(w) >= 5}
        _VOCAB[key] = frozenset(words - _STOP)
    return _VOCAB[key]


_STOP = {"there", "their", "about", "should", "would", "could", "thanks", "great", "first", "still",
         "right", "think", "these", "those", "where", "which", "after", "before", "again", "today",
         "added", "against", "already", "anyone", "anything", "comes", "doing", "every", "everyone",
         "everything", "extra", "higher", "lower", "maybe", "might", "missing", "morning", "nearly",
         "other", "others", "perfect", "really", "since", "something", "sounds", "start", "starting",
         "though", "three", "until", "using", "while", "works", "within", "without", "about", "being",
         "going", "looks", "looking", "makes", "match", "matches", "great", "mostly", "never", "always", "people", "thing", "things"}


_KEYWORD = re.compile(r"^[a-z][a-z \-]{2,40}$")


def _validate_attachment(att: Any, kind: str, forbidden: Iterable[str]) -> Optional[Dict[str, Any]]:
    if not isinstance(att, Mapping):
        return None
    out: Dict[str, Any] = {}
    k = str(att.get("kind") or "").lower()
    if k in ATTACHMENT_KINDS:
        out["kind"] = k
    scene = str(att.get("scene") or "").strip().lower()[:80]
    if scene and not ftg._BANNED.search(scene) and not mentions_real_name(scene, forbidden) \
            and not re.search(r"\b(?:people|person|man|woman|men|women|face|portrait|selfie|team photo)\b", scene):
        out["scene"] = scene
    kws = []
    for kw in att.get("keywords") or []:
        kw = str(kw).strip().lower()
        if _KEYWORD.match(kw) and not ftg._BANNED.search(kw) and not mentions_real_name(kw, forbidden) \
                and not re.search(r"\b(?:people|person|man|woman|face|portrait|selfie)\b", kw):
            kws.append(kw)
    if kws:
        out["keywords"] = kws[:3]
    return out or None


def _validate_facts(new: Any, forbidden: Iterable[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not isinstance(new, Mapping):
        return out
    for k, v in list(new.items())[:2]:
        key = re.sub(r"[^a-z0-9_]+", "_", str(k).lower()).strip("_")[:24]
        val = re.sub(r"\s+", " ", str(v)).strip()[:60]
        if not key or not val or key in _CORE_FACTS:
            continue
        if ftg._BANNED.search(val) or mentions_real_name(val, forbidden) or "<" in val:
            continue
        out[key] = val
    return out


_CORE_FACTS = {"vendor", "contact", "place", "team", "project", "ref", "invoice", "dn", "items",
               "subtotal", "amount", "count", "count_label", "issued", "due", "due_iso", "due_day",
               "city", "extra", "shared"}


# ── Turns ─────────────────────────────────────────────────────────────────────

def _history(meta: Mapping[str, Any], story: DecoyStory) -> List[Tuple[str, str]]:
    cast = story.cast or {}
    out = []
    for sender_id, text in meta.get("history") or []:
        text = str(text or "").strip()
        if text and not ftg._BANNED.search(text):
            out.append((cast.get(str(sender_id), "Coworker"), text[:160]))
    return out


def _llm_enabled() -> bool:
    return _on("DECOY_LLM")


def story_turn(db, context: Mapping[str, Any], *, kind: str = "text", length_hint: int = 0,
               now: Optional[datetime] = None, record: bool = True,
               llm: Optional[Callable[[str, float], Optional[Dict[str, Any]]]] = None,
               allow_llm: bool = True) -> Optional[Dict[str, Any]]:
    """
    The next decoy turn for a conversation: {"text", "attachment", "source"}.

    Returns None when the context carries no story metadata (old callers),
    so the caller can keep its previous behaviour.
    """
    meta = context.get("story_meta")
    state = context.get("story")
    if not isinstance(meta, Mapping) or not isinstance(state, Mapping) or not meta.get("conv_key"):
        return None
    now = now or datetime.utcnow()
    today = now.strftime("%Y-%m-%d")
    story = get_or_create_story(db, meta, now)
    view = _story_view(story, today)
    forbidden = list(meta.get("forbidden") or [])
    used = list(state.get("used") or []) + list(meta.get("used_extra") or [])
    today_senders = list(state.get("today_senders") or [])
    sender = state.get("sender")

    planned = decoy_conversation.next_line_info(
        conv_key=str(meta["conv_key"]), day_index=view["days"], today_senders=today_senders,
        sender=sender, used=used, is_group=bool(meta.get("is_group")), story=view,
    )
    result: Dict[str, Any] = {"text": planned["text"], "attachment": None, "source": "script", "new_facts": {}}

    if allow_llm and (llm is not None or _llm_enabled()):
        call = llm or _llm_json
        role = (story.cast or {}).get(str(sender), "Coworker")
        prompt = build_prompt(story, speaker_role=role, kind=kind, length_hint=length_hint, now=now,
                              history=_history(meta, story), suggestion=planned["text"])
        tries = int(_cfg("DECOY_STORY_LLM_TRIES", "3"))
        budget = float(_cfg("DECOY_STORY_LLM_BUDGET", "10"))
        per_call = float(_cfg("DECOY_LLM_CONTEXT_TIMEOUT", "6"))
        deadline = time.monotonic() + budget
        for _ in range(max(1, tries)):
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                break
            data = call(prompt, min(per_call, remaining))
            if not data:
                continue
            text = validate_line(data.get("text"), used=used, forbidden=forbidden, facts=story.facts or {},
                                 first_of_day=not today_senders, kind=kind, scenario_key=story.scenario_key)
            if text is None:
                continue
            result = {
                "text": text,
                "attachment": _validate_attachment(data.get("attachment"), kind, forbidden),
                "new_facts": _validate_facts(data.get("new_facts"), forbidden),
                "source": "llm",
            }
            break
        if result["source"] != "llm":
            logger.info("decoy story: LLM gave nothing usable, using the scripted line")

    if record:
        if result.get("new_facts"):
            facts = dict(story.facts or {})
            extra = dict(facts.get("extra") or {})
            extra.update(result["new_facts"])
            facts["extra"] = dict(list(extra.items())[-20:])
            story.facts = facts
        _advance(story, today, view, planned.get("thread_no"))
    return result


def story_text(db, context: Mapping[str, Any], *, length_hint: int = 0,
               now: Optional[datetime] = None) -> Optional[str]:
    """Text decoy for a message, or None to let the caller use the old generator."""
    try:
        turn = story_turn(db, context, kind="text", length_hint=length_hint, now=now)
    except Exception:
        logger.exception("decoy story turn failed")
        return None
    return turn["text"] if turn else None


# ── Media plans ───────────────────────────────────────────────────────────────

_IMAGE_EXT = {".jpg", ".jpeg", ".png", ".heic", ".heif", ".gif", ".webp", ".bmp", ".tif", ".tiff"}
_VIDEO_EXT = {".mp4", ".mov", ".m4v", ".3gp", ".webm", ".mkv", ".avi"}
DOC_KINDS = ("invoice", "delivery", "minutes", "memo")
IMAGE_KINDS = ("meme", "screenshot", "receipt", "whiteboard")


def media_class(media_type: Optional[str], content_type: Optional[str], filename: Optional[str]) -> str:
    """photo / video / voice / document, from metadata only."""
    mt = str(media_type or "").lower()
    ct = str(content_type or "").lower()
    ext = os.path.splitext(str(filename or ""))[1].lower()
    if mt == "voice" or ct == "media/voice" or ct.startswith("audio/"):
        return "voice"
    if mt in ("photo", "image") or ct.startswith("image/") or ct in ("media/image", "media/photo") or ext in _IMAGE_EXT:
        return "photo"
    if mt == "video" or ct.startswith("video/") or ct == "media/video" or ext in _VIDEO_EXT:
        return "video"
    return "document"


_LABELS = {
    "photo": "the photo of the {scene}",
    "whiteboard": "the whiteboard notes",
    "receipt": "the receipt",
    "screenshot": "the screenshot",
    "meme": "the meme",
    "video": "the video of the {scene}",
    "invoice": "invoice {invoice}",
    "delivery": "the delivery note",
    "minutes": "the meeting minutes",
    "memo": "the memo",
}

_CAPTIONS = {
    "photo": ["Here's the {scene}", "Photo of the {scene}", "This is the {scene} now"],
    "whiteboard": ["Notes from the board for {project}", "Board from this morning", "Whiteboard for {project}"],
    "receipt": ["Receipt for the {item}", "Receipt from {vendor}", "Here's the receipt"],
    "screenshot": ["Screenshot of the thread with {vendor}", "Screenshot for {project}", "See the screenshot"],
    "meme": ["This week on {project}", "Accurate"],
    "video": ["Quick video of the {scene}", "Video of the {scene}"],
    "invoice": ["Invoice {invoice} from {vendor}", "{vendor} invoice attached"],
    "delivery": ["Delivery note from {vendor}", "Signed delivery note"],
    "minutes": ["Minutes from the {project} meeting", "Meeting minutes attached"],
    "memo": ["Memo on {project}", "Draft memo for {project}"],
}


def _weighted(rng: random.Random, mix: Sequence[Sequence[Any]]) -> str:
    total = sum(int(w) for _, w in mix)
    roll = rng.uniform(0, total)
    upto = 0.0
    for name, w in mix:
        upto += int(w)
        if roll <= upto:
            return str(name)
    return str(mix[-1][0])


def _media_facts(story: DecoyStory, recent_lines: Sequence[str]) -> Dict[str, Any]:
    """What image/document templates need, all from the ledger."""
    f = story.facts or {}
    sc = _scenario(story)
    return {
        "vendor": f.get("vendor"), "contact": f.get("contact"), "place": f.get("place"),
        "project": f.get("project"), "ref": f.get("ref"), "invoice": f.get("invoice"), "dn": f.get("dn"),
        "items": f.get("items") or [], "amount": f.get("amount"), "subtotal": f.get("subtotal"),
        "issued": f.get("issued"), "due_iso": f.get("due_iso"), "city": f.get("city"),
        "team": f.get("team"), "count": f.get("count"), "count_label": f.get("count_label"),
        "board": sc.get("board") or [], "memo_subject": sc.get("memo_subject", "").format(place=f.get("place")),
        "agenda": [t["turns"][0].format(**_safe_vars(f)) for t in sc["threads"]][:5],
        "chat_lines": [str(x)[:60] for x in list(recent_lines)[-8:]],
    }


class _SafeDict(dict):
    def __missing__(self, key):
        return ""


def _safe_vars(f: Mapping[str, Any]) -> Dict[str, Any]:
    d = _SafeDict({k: v for k, v in f.items() if isinstance(v, (str, int))})
    d["amount"] = _money(f.get("amount") or 0)
    d["item"] = (f.get("items") or [["supplies"]])[0][0].lower()
    d["doc"] = "the tracker"
    d["time"] = "2pm"
    d["day"] = f.get("due_day") or "Thursday"
    return d


def plan_media(db, context: Mapping[str, Any], *, media_id: str, media_kind: str,
               decoy_kind: Optional[str] = None, file_size: int = 0,
               now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """
    Decide what a media decoy shows, from the story (scripted, fast, at send
    time). The LLM, when on, refines scene/keywords/caption later in the
    background job. Returns the plan dict or None without story metadata.
    """
    meta = context.get("story_meta")
    if not isinstance(meta, Mapping) or not meta.get("conv_key"):
        return None
    now = now or datetime.utcnow()
    story = get_or_create_story(db, meta, now)
    sc = _scenario(story)
    f = dict(story.facts or {})
    rng = _rng(media_id, "plan")
    clean = os.path.splitext(str(media_id))[0]

    if media_kind == "photo":
        kind = decoy_kind if decoy_kind in IMAGE_KINDS else _weighted(rng, sc["image_mix"])
    elif media_kind == "video":
        kind = "video"
    elif media_kind == "voice":
        kind = "voice"
    else:
        kind = decoy_kind if decoy_kind in DOC_KINDS else rng.choice(sc["doc_kinds"])

    scene = rng.choice(sc["video_terms"] if kind == "video" else sc["photo_terms"])
    vars_ = _safe_vars(f)
    vars_["scene"] = scene
    plan: Dict[str, Any] = {
        "seed": clean, "kind": kind, "media_kind": media_kind, "scene": scene,
        "keywords": [scene] + [t for t in rng.sample(sc["photo_terms"], k=2) if t != scene][:1],
        "target_size": int(file_size or 0) or None,
        "scenario": story.scenario_key,
        "facts": _media_facts(story, [t for _s, t in (meta.get("history") or [])]),
        # Ids only, so the background job can look up names to REJECT.
        "participant_ids": [int(p["id"]) for p in meta.get("participants") or [] if p.get("id") is not None],
        "locked_kind": decoy_kind if decoy_kind in IMAGE_KINDS + DOC_KINDS else None,
    }
    if kind == "voice":
        # Scripted by default: the upload request should not wait on the LLM.
        turn = story_turn(db, context, kind="voice", length_hint=0, now=now,
                          allow_llm=_on("DECOY_STORY_LLM_VOICE_SYNC"))
        plan["text"] = turn["text"] if turn else None
        # Rough duration from the file: voice notes are ~4 KB per second.
        plan["duration"] = max(2.0, min(45.0, (file_size or 0) / 4000.0)) if file_size else None
    else:
        plan["text"] = rng.choice(_CAPTIONS[kind]).format_map(vars_)
        label = _LABELS[kind].format_map(vars_)
        shared = list(f.get("shared") or [])
        shared.append({"kind": kind, "label": label, "day": now.strftime("%Y-%m-%d")})
        f["shared"] = shared[-20:]
        story.facts = f
        _advance(story, now.strftime("%Y-%m-%d"), _story_view(story, now.strftime("%Y-%m-%d")), None)
    return plan


def refine_plan_with_llm(plan: Dict[str, Any], story: DecoyStory, forbidden: Iterable[str],
                         used: Iterable[str], now: Optional[datetime] = None,
                         llm: Optional[Callable[[str, float], Optional[Dict[str, Any]]]] = None) -> Dict[str, Any]:
    """Background: let the LLM choose scene/keywords/caption for a media decoy. Falls back silently."""
    if plan.get("kind") in ("voice",) or not (llm or _llm_enabled()):
        return plan
    call = llm or _llm_json
    now = now or datetime.utcnow()
    prompt = build_prompt(story, speaker_role="Coworker", kind=plan["media_kind"], length_hint=0, now=now,
                          history=[], suggestion=plan.get("text"))
    for _ in range(int(_cfg("DECOY_STORY_LLM_TRIES", "3"))):
        data = call(prompt, float(_cfg("DECOY_LLM_CONTEXT_TIMEOUT", "6")) * 2)
        if not data:
            continue
        att = _validate_attachment(data.get("attachment"), plan["media_kind"], forbidden) or {}
        caption = validate_line(data.get("text"), used=used, forbidden=forbidden, facts=story.facts or {},
                                first_of_day=False, kind="caption", scenario_key=story.scenario_key)
        if not att and not caption:
            continue
        new = dict(plan)
        allowed = {"photo": ("photo", "whiteboard", "receipt", "screenshot"), "video": ("video",)}.get(
            plan["media_kind"], ())
        if att.get("kind") in allowed and plan.get("locked_kind") is None:
            new["kind"] = att["kind"]
        if att.get("scene"):
            new["scene"] = att["scene"]
        if att.get("keywords"):
            new["keywords"] = att["keywords"]
        if caption:
            new["text"] = caption
        new["source"] = "llm"
        return new
    return plan


# ── Building media files ──────────────────────────────────────────────────────

def build_media(plan: Mapping[str, Any], out_dir: str) -> Dict[str, Any]:
    """
    Build the decoy file for a plan. Deterministic for templates and
    documents; stock search is best-effort and falls back to a template.
    Returns {"kind", "file_path", "mime", "poster_path"}.
    """
    from decoy_document import generate_decoy_document
    from decoy_image import generate_decoy_image

    os.makedirs(out_dir, exist_ok=True)
    seed = str(plan["seed"])
    kind = str(plan["kind"])
    facts = plan.get("facts") or {}
    size = plan.get("target_size")

    def write(data: bytes, ext: str) -> str:
        path = os.path.join(out_dir, f"{seed}.{ext}")
        tmp = os.path.join(out_dir, f".tmp_{uuid.uuid4().hex}.{ext}")
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
        return path

    if kind == "document" or kind in DOC_KINDS:
        pdf, _name = generate_decoy_document(seed=seed, target_size=size, kind=kind if kind in DOC_KINDS else None,
                                             facts=facts)
        return {"kind": kind, "file_path": write(pdf, "pdf"), "mime": "application/pdf", "poster_path": None}

    if kind == "video":
        clip = None
        if not _on("DECOY_STORY_OFFLINE"):
            try:
                from decoy_web_media import fetch_web_decoy_video
                clip = fetch_web_decoy_video(seed=seed, terms=plan.get("keywords") or [plan.get("scene")])
            except Exception:
                logger.exception("decoy video search failed")
        if clip:
            mp4, poster = clip
            return {"kind": "video", "file_path": write(mp4, "mp4"), "mime": "video/mp4",
                    "poster_path": write(poster, "jpg")}
        kind = "photo"  # no clip: a still from the same scene

    if kind == "photo":
        photo = None
        if not _on("DECOY_STORY_OFFLINE"):
            try:
                from decoy_web_media import fetch_web_decoy_image
                photo = fetch_web_decoy_image(seed=seed, target_size=size,
                                              terms=plan.get("keywords") or [plan.get("scene")])
            except Exception:
                logger.exception("decoy photo search failed")
        if photo:
            jpg = photo[0]
        else:
            # Template that still belongs to the story: the whiteboard for it.
            jpg, _k = generate_decoy_image(seed=seed, target_size=size, kind="whiteboard", facts=facts)
        path = write(jpg, "jpg")
        return {"kind": plan["kind"], "file_path": path, "mime": "image/jpeg",
                "poster_path": path if plan["kind"] == "video" else None}

    jpg, _k = generate_decoy_image(seed=seed, target_size=size, kind=kind if kind in IMAGE_KINDS else None,
                                   facts=facts)
    return {"kind": kind, "file_path": write(jpg, "jpg"), "mime": "image/jpeg", "poster_path": None}


# ── Send-time job and serving ─────────────────────────────────────────────────

_session_factory: Optional[Callable[[], Any]] = None
_out_dir = os.path.join("decoy_cache", "story")
_executor: Optional[ThreadPoolExecutor] = None
_executor_lock = threading.Lock()
SYNC = False  # tests: build inline instead of on the worker pool


def configure(session_factory: Callable[[], Any], out_dir: Optional[str] = None) -> None:
    global _session_factory, _out_dir
    _session_factory = session_factory
    if out_dir:
        _out_dir = out_dir


def out_dir() -> str:
    return _out_dir


def record_media_decoy(db, *, message_id: int, media_id: str, conv_key: str, plan: Mapping[str, Any]) -> MessageDecoy:
    row = MessageDecoy(message_id=int(message_id), media_id=str(media_id), conv_key=conv_key,
                       kind=str(plan["kind"]), plan=dict(plan), text=plan.get("text"), status="pending")
    db.add(row)
    return row


def schedule_build(media_id: str) -> None:
    """Build the decoy in the background (or inline when SYNC)."""
    if SYNC or _on("DECOY_STORY_SYNC"):
        _build_job(media_id)
        return
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=int(_cfg("DECOY_STORY_WORKERS", "2")),
                                           thread_name_prefix="decoy-story")
    _executor.submit(_build_job, media_id)


def _build_job(media_id: str) -> None:
    if _session_factory is None:
        return
    db = _session_factory()
    if db is None:
        return
    try:
        row = db.query(MessageDecoy).filter(MessageDecoy.media_id == media_id).first()
        if row is not None:
            ensure_built(db, row)
    except Exception:
        logger.exception("decoy story build failed for %s", media_id)
    finally:
        db.close()


def _lock_path(media_id: str) -> str:
    return os.path.join(_out_dir, f".lock_{os.path.splitext(media_id)[0]}")


def _acquire(path: str, wait: float) -> bool:
    """Cross-process lock file. A lock older than two minutes is stale."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    end = time.monotonic() + wait
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            return True
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(path) > 120:
                    os.remove(path)
                    continue
            except OSError:
                continue
            if time.monotonic() >= end:
                return False
            time.sleep(0.2)


def _ready(row: MessageDecoy) -> bool:
    if row.status != "ready":
        return False
    if row.kind == "voice":
        return True
    return bool(row.file_path and os.path.exists(row.file_path))


def ensure_built(db, row: MessageDecoy, wait: float = 25.0) -> Optional[MessageDecoy]:
    """
    Make sure the stored decoy exists, building it once. Every caller gets the
    same file: the build runs under a lock, and whoever comes second reads the
    finished row. Returns the row, or None if it could not be built.
    """
    if _ready(row):
        return row
    if row.kind == "voice":
        # The words are fixed in the plan; audio is cloned on first play.
        row.status, row.ready_at = "ready", datetime.utcnow()
        db.commit()
        return row
    lock = _lock_path(str(row.media_id))
    if not _acquire(lock, wait):
        db.refresh(row)
        return row if _ready(row) else None
    try:
        db.refresh(row)
        if _ready(row):
            return row
        plan = dict(row.plan or {})
        if plan.get("source") != "llm" and _llm_enabled():
            story = db.query(DecoyStory).filter(DecoyStory.conv_key == row.conv_key).first()
            if story is not None:
                plan = refine_plan_with_llm(plan, story, real_names(db, plan.get("participant_ids") or []),
                                            [row.text or ""])
        built = build_media(plan, _out_dir)
        row.plan = plan
        row.text = plan.get("text")
        row.file_path = built["file_path"]
        row.poster_path = built.get("poster_path")
        row.mime = built["mime"]
        row.kind = built["kind"] if built["kind"] != "photo" or row.kind != "video" else row.kind
        row.status, row.ready_at, row.error = "ready", datetime.utcnow(), None
        db.commit()
        return row
    except Exception as exc:
        logger.exception("decoy build failed for %s", row.media_id)
        db.rollback()
        row = db.query(MessageDecoy).filter(MessageDecoy.id == row.id).first()
        if row is not None:
            row.status, row.error = "failed", f"{type(exc).__name__}: {exc}"[:250]
            db.commit()
        return None
    finally:
        try:
            os.remove(lock)
        except OSError:
            pass


def real_names(db, user_ids: Sequence[int]) -> List[str]:
    """Usernames, full names and organisation names, used only to reject output."""
    from database_models import Organization, User
    names: List[str] = []
    if not user_ids:
        return names
    users = db.query(User).filter(User.id.in_(list(user_ids))).all()
    org_ids = {u.organization_id for u in users if getattr(u, "organization_id", None)}
    for u in users:
        names += [str(v) for v in (u.username, u.full_name) if v]
    if org_ids:
        names += [str(o.name) for o in db.query(Organization).filter(Organization.id.in_(org_ids)).all() if o.name]
    return names


def stored_decoy(db, media_id: str) -> Optional[MessageDecoy]:
    """The send-time decoy for a media file, building it now if still pending."""
    try:
        row = db.query(MessageDecoy).filter(MessageDecoy.media_id == media_id).first()
    except Exception:
        logger.exception("message_decoys lookup failed (migration not run?)")
        try:
            db.rollback()
        except Exception:
            pass
        return None
    if row is None or row.status == "failed":
        return None
    return ensure_built(db, row)
