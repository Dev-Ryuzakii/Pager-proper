"""
Who may read meeting notes, and the small decisions around tasks, sharing
and retention. The transcription pipeline itself stays in meeting_ai.py.
The server never writes a chat message for shared notes: the client encrypts
the text this module formats.
"""

import json
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

import channels
from org_guests import active_org_id
from org_privileges import has_org_privilege, is_org_account
from database_models import (
    ConferenceParticipant,
    GroupMember,
    Meeting,
    MeetingRecording,
    Organization,
    Task,
    TaskAssignee,
    User,
)


def notes_body(raw: Optional[str]) -> Optional[dict]:
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def notes_view(recording, include_transcript: bool = False) -> dict:
    out = {
        "recording_id": int(recording.id),
        "ai_status": recording.ai_status,
        "ai_error": recording.ai_error,
        "providers": recording.ai_providers,
        "processed_at": recording.ai_processed_at.isoformat() if recording.ai_processed_at else None,
        "notes": notes_body(recording.notes_json),
        "segments": recording.transcript_segments or None,
    }
    if include_transcript:
        out["transcript"] = recording.transcript
    return out


def naive_utc(now: Optional[datetime] = None) -> datetime:
    """ai_started_at is TIMESTAMP WITHOUT TIME ZONE. Store naive UTC so the session TimeZone cannot shift it."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is not None:
        return now.astimezone(timezone.utc).replace(tzinfo=None)
    return now


def processing_is_stale(ai_status: Optional[str], started_at: Optional[datetime], now: datetime) -> bool:
    """A restart can leave a job processing. Two hours is long enough to have died."""
    if ai_status != "processing" or started_at is None:
        return False
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now - started_at >= timedelta(hours=2)


def start_block(status: Optional[str], ai_status: Optional[str], started_at: Optional[datetime] = None, now: Optional[datetime] = None) -> Optional[tuple]:
    """(http_status, detail) when a notes job must not start."""
    if status != "completed":
        return 409, "Recording is not finished yet"
    now = now or datetime.now(timezone.utc)
    if ai_status == "processing" and not processing_is_stale(ai_status, started_at, now):
        return 409, "Already processing"
    return None


def fail_stale_jobs(rows, now: Optional[datetime] = None) -> int:
    """Mark stuck processing rows failed. Returns how many changed. Does not log text."""
    now = now or datetime.now(timezone.utc)
    changed = 0
    for row in rows:
        started = getattr(row, "ai_started_at", None)
        # A processing row with no start time did not survive a restart.
        if getattr(row, "ai_status", None) == "processing" and (started is None or processing_is_stale("processing", started, now)):
            row.ai_status = "failed"
            row.ai_error = "Processing timed out"
            changed += 1
    return changed


def can_assign_others(is_site_admin: bool, has_assign_tasks: bool, is_group_admin: bool, group_id) -> bool:
    """Same split as POST /tasks: group admin inside a group, assign_tasks otherwise."""
    if is_site_admin:
        return True
    if group_id:
        return bool(is_group_admin)
    return bool(has_assign_tasks)


def assignee_for_action(can_assign: bool, matched_id: Optional[int], caller_id: int) -> Optional[int]:
    """Without assign permission the task stays unassigned, unless it is the caller."""
    if matched_id is None:
        return None
    if can_assign or int(matched_id) == int(caller_id):
        return int(matched_id)
    return None


def match_assignee(owner: str, people: list) -> Optional[int]:
    """people: {id, username, full_name}. None when the name is missing or ambiguous."""
    needle = (owner or "").strip().casefold()
    if not needle:
        return None
    hits = []
    for person in people:
        names = {
            (person.get("username") or "").casefold(),
            (person.get("full_name") or "").casefold(),
        }
        names.discard("")
        if needle in names:
            hits.append(person["id"])
    unique = list(dict.fromkeys(hits))
    if len(unique) != 1:
        return None
    return int(unique[0])


def share_markdown(notes: Optional[dict]) -> str:
    """Plain text the client encrypts. Empty string when there are no notes."""
    if not notes:
        return ""
    lines = []
    summary = (notes.get("summary") or "").strip()
    if summary:
        lines.append(summary)
    for label, key in (("Key points", "key_points"), ("Decisions", "decisions")):
        items = [str(x).strip() for x in (notes.get(key) or []) if str(x).strip()]
        if items:
            lines.append("")
            lines.append(label)
            lines.extend(f"- {item}" for item in items)
    actions = notes.get("action_items") or []
    rendered = []
    for item in actions:
        if not isinstance(item, dict):
            continue
        task = str(item.get("task") or "").strip()
        if not task:
            continue
        extra = " ".join(
            part for part in (
                f"({item.get('owner')})" if item.get("owner") else "",
                f"due {item.get('due')}" if item.get("due") else "",
            ) if part
        )
        rendered.append(f"- {task}" + (f" {extra}" if extra else ""))
    if rendered:
        lines.append("")
        lines.append("Action items")
        lines.extend(rendered)
    return "\n".join(lines).strip()


def recording_is_expired(ended_at: Optional[datetime], cutoff: datetime) -> bool:
    return ended_at is not None and ended_at <= cutoff


class OrgNotesSetting(BaseModel):
    auto_meeting_notes: bool


def _task_assignee_id(db: Session, task_id: int) -> Optional[int]:
    row = db.query(TaskAssignee).filter(TaskAssignee.task_id == task_id).first()
    return int(row.user_id) if row else None


def _load(db: Session, recording_id: int) -> MeetingRecording:
    row = db.query(MeetingRecording).filter(MeetingRecording.id == recording_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Recording not found")
    return row


def participant_was_admitted(status, is_active, left_at) -> bool:
    """Invitees, the waiting room, and denied people never saw the call."""
    if status != "admitted":
        return False
    return bool(is_active) or left_at is not None


def _participant_ids(db: Session, recording: MeetingRecording) -> set:
    ids = set()
    rows = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == recording.conference_id
    ).all()
    for row in rows:
        if participant_was_admitted(row.status, row.is_active, row.left_at):
            ids.add(row.user_id)
    if recording.started_by_user_id:
        ids.add(recording.started_by_user_id)
    return ids


def _require_reader(db: Session, recording: MeetingRecording, user) -> None:
    if getattr(user, "is_admin", False):
        return
    if int(user.id) not in _participant_ids(db, recording):
        raise HTTPException(status_code=403, detail="Not a participant in this meeting")


def _people(db: Session, recording: MeetingRecording) -> list:
    ids = _participant_ids(db, recording)
    if not ids:
        return []
    rows = db.query(User).filter(User.id.in_(ids)).all()
    return [{"id": int(row.id), "username": row.username or "", "full_name": row.full_name or ""} for row in rows]


def install_meeting_notes_routes(app: FastAPI, get_current_user, get_database_session, start_job, audit):
    """start_job(recording_id) queues the pipeline. audit(db, user_id, event, description)."""

    @app.get("/meetings/recordings/{recording_id}/notes")
    async def get_notes(
        recording_id: int,
        include_transcript: bool = False,
        current_user=Depends(get_current_user),
        db: Session = Depends(get_database_session),
    ):
        recording = _load(db, recording_id)
        _require_reader(db, recording, current_user)
        return notes_view(recording, include_transcript)

    @app.post("/meetings/recordings/{recording_id}/notes", status_code=202)
    async def start_notes(
        recording_id: int,
        background_tasks: BackgroundTasks,
        current_user=Depends(get_current_user),
        db: Session = Depends(get_database_session),
    ):
        recording = _load(db, recording_id)
        _require_reader(db, recording, current_user)
        denied = take_notes_job(db, recording, current_user, False)
        if denied:
            raise HTTPException(status_code=denied[0], detail=denied[1])
        background_tasks.add_task(start_job, recording_id)
        return {"recording_id": recording_id, "ai_status": "processing"}

    @app.post("/meetings/recordings/{recording_id}/notes/action-items/{index}/task", status_code=201)
    async def action_item_task(
        recording_id: int,
        index: int,
        current_user=Depends(get_current_user),
        db: Session = Depends(get_database_session),
    ):
        recording = _load(db, recording_id)
        _require_reader(db, recording, current_user)
        notes = notes_body(recording.notes_json) or {}
        items = notes.get("action_items") or []
        if index < 0 or index >= len(items) or not isinstance(items[index], dict):
            raise HTTPException(status_code=404, detail="Action item not found")
        item = items[index]
        title = str(item.get("task") or "").strip()
        if not title:
            raise HTTPException(status_code=404, detail="Action item not found")
        if item.get("task_id"):
            existing = db.query(Task).filter(Task.id == int(item["task_id"])).first()
            if existing:
                return JSONResponse(status_code=200, content={
                    "task_id": int(existing.id),
                    "title": existing.title,
                    "assignee_id": _task_assignee_id(db, existing.id),
                })
        meeting = db.query(Meeting).filter(Meeting.conference_id == recording.conference_id).first()
        group_id = meeting.group_id if meeting else None
        membership = None
        if group_id:
            membership = db.query(GroupMember).filter(
                GroupMember.group_id == group_id, GroupMember.user_id == int(current_user.id)
            ).first()
        allowed = can_assign_others(
            bool(getattr(current_user, "is_admin", False)),
            has_org_privilege(current_user, "assign_tasks"),
            bool(membership and channels.is_group_admin_role(membership.role)),
            group_id,
        )
        assignee = assignee_for_action(
            allowed,
            match_assignee(str(item.get("owner") or ""), _people(db, recording)),
            int(current_user.id),
        )
        task = Task(
            group_id=group_id,
            created_by_id=int(current_user.id),
            title=title[:255],
            description=str(item.get("due") or "").strip() or None,
        )
        db.add(task)
        db.flush()
        if assignee:
            db.add(TaskAssignee(task_id=task.id, user_id=assignee))
        item["task_id"] = int(task.id)
        notes["action_items"] = items
        recording.notes_json = json.dumps(notes)
        db.commit()
        db.refresh(task)
        return {"task_id": int(task.id), "title": task.title, "assignee_id": assignee}

    @app.post("/meetings/recordings/{recording_id}/notes/share")
    async def share_notes(
        recording_id: int,
        current_user=Depends(get_current_user),
        db: Session = Depends(get_database_session),
    ):
        """Returns text for the client to encrypt into the meeting channel. Nothing is posted here."""
        recording = _load(db, recording_id)
        _require_reader(db, recording, current_user)
        notes = notes_body(recording.notes_json)
        if not notes:
            raise HTTPException(status_code=409, detail="Notes are not ready")
        meeting = db.query(Meeting).filter(Meeting.conference_id == recording.conference_id).first()
        return {
            "group_id": int(meeting.group_id) if meeting and meeting.group_id else None,
            "text": share_markdown(notes),
        }

    @app.get("/org/meeting-notes")
    async def get_org_setting(
        current_user=Depends(get_current_user),
        db: Session = Depends(get_database_session),
    ):
        org = _org(db, current_user)
        return {"auto_meeting_notes": bool(org.auto_meeting_notes)}

    @app.put("/org/meeting-notes")
    async def set_org_setting(
        body: OrgNotesSetting,
        current_user=Depends(get_current_user),
        db: Session = Depends(get_database_session),
    ):
        if not _can_edit_org(current_user):
            raise HTTPException(status_code=403, detail="Only an organization admin can change this")
        org = _org(db, current_user)
        org.auto_meeting_notes = body.auto_meeting_notes
        db.commit()
        audit(db, int(current_user.id), "auto_meeting_notes", f"organization {org.id} auto_meeting_notes={body.auto_meeting_notes}")
        return {"auto_meeting_notes": bool(org.auto_meeting_notes)}


def _org(db: Session, user) -> Organization:
    org_id = active_org_id(user)
    org = db.query(Organization).filter(Organization.id == org_id).first() if org_id else None
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return org


def _can_edit_org(user) -> bool:
    """Who may toggle auto transcription. manage_groups is not enough."""
    return bool(
        getattr(user, "is_admin", False)
        or is_org_account(user)
        or has_org_privilege(user, "manage_staff")
    )


def recording_banner(is_recording: bool) -> dict:
    """Late joiners did not see the websocket that went out when recording started."""
    if not is_recording:
        return {}
    return {"recording": True, "banner": "Recording and transcribing"}


def consent_audit_text(conference_id: int) -> str:
    return f"Recording and transcription started for conference {conference_id}"


def rerun_block(ai_status: Optional[str], is_host: bool, is_admin: bool) -> Optional[tuple]:
    if ai_status == "done" and not (is_host or is_admin):
        return 403, "Only the host or an admin can run notes again"
    return None


def rate_limit_block(hits, now: datetime, limit: int, window_seconds: int) -> bool:
    recent = [t for t in hits if (now - t).total_seconds() < window_seconds]
    return len(recent) >= limit


def remember_hit(hits, now: datetime, window_seconds: int) -> list:
    recent = [t for t in hits if (now - t).total_seconds() < window_seconds]
    recent.append(now)
    return recent


# Per process. One API worker is enough; each extra worker keeps its own window.
_notes_hits = {}


def claim_notes_job(db: Session, recording_id: int, now: datetime) -> bool:
    """One winner. A stale processing row can be claimed again."""
    stored = naive_utc(now)
    cutoff = stored - timedelta(hours=2)
    claimed = db.query(MeetingRecording).filter(
        MeetingRecording.id == recording_id,
        or_(
            MeetingRecording.ai_status.is_(None),
            MeetingRecording.ai_status != "processing",
            and_(
                MeetingRecording.ai_status == "processing",
                or_(MeetingRecording.ai_started_at.is_(None), MeetingRecording.ai_started_at < cutoff),
            ),
        ),
    ).update(
        {MeetingRecording.ai_status: "processing", MeetingRecording.ai_error: None, MeetingRecording.ai_started_at: stored},
        synchronize_session="fetch",
    )
    db.commit()
    return claimed == 1


def take_notes_job(db: Session, recording, user, allow_rerun: bool, now: Optional[datetime] = None) -> Optional[tuple]:
    """None when this caller owns the job. Otherwise (status, detail)."""
    now = now or datetime.now(timezone.utc)
    block = start_block(recording.status, recording.ai_status, getattr(recording, "ai_started_at", None), now)
    if block:
        return block
    denied = rerun_block(
        recording.ai_status,
        int(getattr(recording, "started_by_user_id", 0) or 0) == int(user.id),
        bool(allow_rerun or getattr(user, "is_admin", False)),
    )
    if denied:
        return denied
    limit = int(os.environ.get("MEETING_AI_PER_HOUR", "5") or "5")
    hits = _notes_hits.get(int(user.id), [])
    if rate_limit_block(hits, now, limit, 3600):
        return 429, "Too many transcription requests"
    if not claim_notes_job(db, int(recording.id), now):
        return 409, "Already processing"
    _notes_hits[int(user.id)] = remember_hit(hits, now, 3600)
    return None


def queue_if_enabled(db: Session, recording: MeetingRecording, organization_id: Optional[int]) -> bool:
    """Mark processing when the org asked for notes automatically. Caller queues the job."""
    if not organization_id:
        return False
    org = db.query(Organization).filter(Organization.id == organization_id).first()
    if not org or not org.auto_meeting_notes:
        return False
    if start_block(recording.status, recording.ai_status, getattr(recording, "ai_started_at", None)):
        return False
    recording.ai_status = "processing"
    recording.ai_error = None
    recording.ai_started_at = naive_utc()
    db.commit()
    return True
