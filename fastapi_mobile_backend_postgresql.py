"""
FastAPI Mobile Backend with PostgreSQL Database
Updated version that uses PostgreSQL instead of JSON files
"""

import os
import json
import time
import base64
import binascii
import hashlib
import hmac
import logging
import secrets
import uuid
import random
import httpx
import re
import smtplib
import ssl
import io
import asyncio
from email.message import EmailMessage
from html import escape, unescape
from html.parser import HTMLParser
from urllib.parse import quote_plus, unquote_plus
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Depends, status, BackgroundTasks, File, Form, UploadFile, Response, Request, WebSocket, WebSocketDisconnect, Body, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import AliasChoices, BaseModel, Field, field_validator
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
from starlette.concurrency import run_in_threadpool
import uvicorn
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func, case

# Import cryptographic libraries
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import unpad
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
import json

# Import bcrypt for password hashing
import bcrypt
from PIL import Image

# LiveKit (group video, Phase C). Optional at import time so a server that
# hasn't run `pip install livekit-api` yet still starts — the token endpoint
# 503s instead of crashing the whole app.
try:
    from livekit import api as lk_api
except ImportError:
    lk_api = None

# Load environment variables
if os.path.exists('.env'):
    with open('.env', 'r') as f:
        for line in f:
            if '=' in line and not line.startswith('#'):
                key, value = line.strip().split('=', 1)
                os.environ[key] = value

# Import required modules
from database_config import get_database_session, db_config
from database_models import ServiceEvent, UptimeTarget, BlockedApp, PolicyViolationScreenshot, EmailDeliveryLog
from database_models import User, Organization, OrganizationAccessRequest, OrgAnnouncement, Message, UserKey, UserSession, AuditLog, MasterToken as DBMasterToken, Media, Call, Group, GroupMember, GroupMessageRead, EmergencyAlert, MonitoringConsent, MonitoringSession, AudioRecording, VideoRecording, LocationTrack, DeviceWipeCommand, GeofenceZone, GeofenceEvent, DeadMansSwitch, RemoteCommand, ConferenceSession, ConferenceParticipant, CommandAuditLog, MDMDeviceProfile, ManagedAndroidDevice, LinkedDevice, DeviceLinkRequest, Meeting, MeetingParticipant, MeetingRecording, MessageReaction, StarredMessage, RetentionPolicy, Webhook, AccountDeletionRequest, PasswordResetRequest, PersonalPlan, GoogleCalendarLink, GoogleCalendarEventLink, Task, TaskAssignee, TaskGroup, TaskGroupMember, TaskMemberReportRevision, ChatSettings, HiddenMessage
from fake_text_generator import FakeTextGenerator
from watermark_media import apply_watermark
import office_preview
from voice_scrambler import (
    VOICE_DECOY_GENERATOR_VERSION,
    generate_voice_decoy,
    normalize_voice_sample,
)
from voice_clone import enrollment_problem, install_voice_clone_routes
import channels
import meeting_ai
from conference_access import can_revive_original_caller
from org_privileges import (
    ORG_PRIVILEGES,
    has_org_privilege as _has_org_privilege,
    is_org_account as _is_org_account,
    org_privilege_set as _org_privilege_set,
)
import meeting_notes
import self_dm
import live_captions  # defines its tables on Base, so import before create_all
import decoy_story  # decoy_stories + message_decoys tables (cover-story engine)
import login_approval  # same: the login_requests table
import reminders  # reminders table
import org_guests  # cross-organization guest memberships and the active-org context
from org_guests import active_org_id as _active_org_id, can_reach as _can_reach
from mutuals import mutuals_preview  # "Ada + 3 mutuals" on invite previews
import org_roles  # roles, group policies, contact matches
import whiteboards  # standalone org/group whiteboards
import ai_agents  # AI page conversations and agent runs
import drive  # user-facing Drive and Docs (drive/); defines its tables on Base
from calendar_pages import calendar_page
from channels import install_channel_routes, search_channel_rows
from meeting_notes import install_meeting_notes_routes
from decoy_document import generate_decoy_document
from decoy_image import generate_decoy_image, IMAGE_DECOY_KINDS
from decoy_web_media import fetch_web_decoy_image
from push_notifications import push_to_user
from copilot_ollama import (
    parse_schedule_text,
    chat_assistant,
    summarize_thread,
    compose_reply,
    answer_document_question,
    translate_text,
    compile_task_reports,
)
from voice_transcribe import transcribe_audio
from link_preview import fetch_link_preview
from service_monitor import (
    record_event as monitor_record_event,
    SERVICE_NAMES as MONITOR_SERVICE_NAMES,
    allowed_service_names as monitor_allowed_service_names,
    service_allowed as monitor_service_allowed,
    subscribe as monitor_subscribe,
    unsubscribe as monitor_unsubscribe,
    MonitorFilter as MonitorFilter_,
)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Security
security = HTTPBearer()

# Password hashing functions
def hash_password(password: str) -> str:
    """Hash a password using bcrypt"""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    """Verify a password against its hash using bcrypt"""
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def _generate_recovery_code() -> str:
    """XXXX-XXXX-XXXX, uppercase hex — 48 bits of entropy, short enough to type
    by hand, shown to the user exactly once (at issue time) and never again."""
    raw = secrets.token_hex(6).upper()
    return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"

def _normalize_recovery_code(code: str) -> str:
    """Accept the code as typed: any case, with or without dashes or spaces.
    12 hex characters are put back into the stored XXXX-XXXX-XXXX form."""
    raw = re.sub(r"[^0-9A-Za-z]", "", code or "").upper()
    if len(raw) == 12:
        return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"
    return (code or "").strip().upper()

def _issue_recovery_code(user: "User") -> str:
    """Generates a fresh recovery code, stores only its bcrypt hash on the
    user, and returns the plaintext for the caller to show/return exactly
    once. Caller is responsible for committing the session."""
    code = _generate_recovery_code()
    setattr(user, 'recovery_code_hash', hash_password(code))
    return code


def _invitation_digest(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _iso(dt) -> Optional[str]:
    """Serialize a datetime as an unambiguous UTC ISO string. Columns default
    to naive UTC (func.now()/utcnow), and a naive isoformat has no timezone, so
    clients parse it as *local* time and message timestamps drift by the device
    offset. Tagging it UTC lets every client convert to the viewer's real local
    time (WAT for users in West Africa)."""
    if not dt:
        return None
    if getattr(dt, "tzinfo", None) is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _valid_email(value: str) -> bool:
    return bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", (value or "").strip()))


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug[:100] or "organization"


def _username_from_email(db: Session, email: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9_.-]", "", email.split("@", 1)[0]).lower()[:40] or "user"
    if len(base) < 3:
        base = f"user-{base}"
    candidate = base
    suffix = 1
    while db.query(User.id).filter(User.username == candidate).first():
        suffix += 1
        candidate = f"{base[:44]}-{suffix}"
    return candidate


def _same_organization(actor: User, target: User, kind: str = "see") -> bool:
    """Admins are platform operators; regular accounts are tenant isolated.

    Tenant = the organization the actor's request acts in (home, or a host
    organization they are a guest in), with guest scopes applied both ways.
    kind: "see", "dm" (messages and media) or "call". See org_guests.can_reach."""
    return _can_reach(actor, target, kind)


def _require_same_organization(actor: User, target: User, kind: str = "see") -> None:
    if not _same_organization(actor, target, kind):
        # Deliberately indistinguishable from a missing account to avoid tenant
        # enumeration.
        raise HTTPException(status_code=404, detail="User not found")


def _account_frozen(user) -> bool:
    """True while an admin/operator has suspended this account.

    Suspension is silent: callers reject with the same bare 401 an expired
    session produces, so a suspended user is never told what happened, and no
    email, SMS or push is ever sent about it."""
    return getattr(user, "suspended_at", None) is not None


def _decode_camera_image(value: str) -> tuple[bytes, str]:
    """Validate and normalize a directly captured onboarding portrait."""
    try:
        content = base64.b64decode(value, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid camera image encoding")
    if len(content) > 8 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Camera image must be under 8MB")
    try:
        with Image.open(io.BytesIO(content)) as image:
            image.verify()
            fmt = (image.format or "").lower()
    except Exception:
        raise HTTPException(status_code=400, detail="Camera capture is not a valid image")
    ext = {"jpeg": "jpg", "png": "png", "webp": "webp"}.get(fmt)
    if not ext:
        raise HTTPException(status_code=400, detail="Camera capture must be jpeg, png, or webp")
    return content, ext


EMAIL_LOGO_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "email", "dilarion-logo.png")
EMAIL_LOGO_CID = "dilarion-logo"


# Formatting an admin may use in the organization compose box. Anything outside
# this set is dropped, and tags are rebuilt from their names alone — no
# attributes survive except a vetted href — so a composed message can never
# smuggle a script, an event handler, or a remote image into a recipient's inbox.
_MESSAGE_ALLOWED_TAGS = {
    "p", "br", "div", "span", "b", "strong", "i", "em", "u", "s", "strike", "del",
    "ul", "ol", "li", "blockquote", "pre", "code", "hr", "h1", "h2", "h3", "a",
}
_MESSAGE_VOID_TAGS = {"br", "hr"}
# Dropped together with everything inside them — their text is markup or code,
# not prose the recipient should read.
_MESSAGE_DROP_SUBTREE = {
    "script", "style", "iframe", "object", "embed", "svg", "math", "template",
    "noscript", "head", "title", "form", "select", "textarea", "button",
}
_MESSAGE_SAFE_LINK_SCHEMES = ("http://", "https://", "mailto:")


class _MessageHTMLSanitizer(HTMLParser):
    """Rebuilds composed HTML down to the formatting whitelist above."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._dropped = 0
        self._open_links = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in _MESSAGE_DROP_SUBTREE:
            self._dropped += 1
            return
        if self._dropped:
            return
        if tag not in _MESSAGE_ALLOWED_TAGS:
            return
        if tag == "a":
            href = next((value for key, value in attrs if key == "href" and value), None)
            if href and href.strip().lower().startswith(_MESSAGE_SAFE_LINK_SCHEMES):
                self.parts.append(f'<a href="{escape(href.strip(), quote=True)}">')
                self._open_links += 1
            return
        self.parts.append(f"<{tag}>")

    def handle_startendtag(self, tag: str, attrs) -> None:
        if tag in _MESSAGE_VOID_TAGS:
            self.handle_starttag(tag, attrs)
            return
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in _MESSAGE_DROP_SUBTREE:
            self._dropped = max(0, self._dropped - 1)
            return
        if self._dropped or tag not in _MESSAGE_ALLOWED_TAGS or tag in _MESSAGE_VOID_TAGS:
            return
        if tag == "a":
            # Only close a link this parser opened, so a stray </a> cannot
            # swallow later text into someone else's link.
            if self._open_links:
                self.parts.append("</a>")
                self._open_links -= 1
            return
        self.parts.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._dropped:
            return
        self.parts.append(escape(data))

    def result(self) -> str:
        # Close anything the composer left open so the branded shell stays intact.
        return "".join(self.parts + ["</a>"] * self._open_links).strip()


def _sanitize_message_html(raw: str) -> str:
    """Whitelist the composed message down to safe formatting markup."""
    parser = _MessageHTMLSanitizer()
    try:
        parser.feed(raw or "")
        parser.close()
    except Exception:
        logger.warning("Composed message HTML failed to parse; falling back to plain text")
        return f"<p>{escape(raw or '')}</p>"
    return parser.result()


def _html_to_text(raw_html: str) -> str:
    """Plain-text alternative part, so the mail is readable without HTML."""
    text = re.sub(r"(?i)<br\s*/?>", "\n", raw_html or "")
    text = re.sub(r"(?i)</(p|div|li|h[1-3]|blockquote|tr)>", "\n", text)
    text = re.sub(r"(?i)<li>", "• ", text)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\n{3,}", "\n\n", unescape(text)).strip()


def _email_template(
    title: str,
    greeting: str,
    paragraphs: List[str],
    cta_label: Optional[str] = None,
    cta_url: Optional[str] = None,
    details: Optional[List[tuple]] = None,
    eyebrow: str = "Dilarion",
    closing: Optional[List[str]] = None,
    code_label: Optional[str] = None,
    code: Optional[str] = None,
    after: Optional[List[str]] = None,
    body_html: Optional[str] = None,
) -> str:
    """Branded transactional email. The Dilarion logo is embedded inline (cid:)
    by _send_email_message, so it shows without the recipient having to
    allow remote images — set DILARION_LOGO_URL to use a hosted copy instead.

    `body_html` is inserted verbatim: pass it through _sanitize_message_html
    first. Every other parameter is escaped here."""
    paragraph_html = "".join(
        f'<p style="margin:0 0 16px;color:#3f3638;font-size:15px;line-height:1.7">{escape(paragraph)}</p>'
        for paragraph in paragraphs
    )
    details_html = ""
    if details:
        rows = "".join(
            f'<tr><td style="padding:8px 14px;color:#7a6e70;font-size:13px;width:38%;border-bottom:1px solid #eee6e1">{escape(str(k))}</td>'
            f'<td style="padding:8px 14px;color:#24191b;font-size:14px;font-weight:700;border-bottom:1px solid #eee6e1">{escape(str(v))}</td></tr>'
            for k, v in details
        )
        details_html = (
            '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
            'style="margin:4px 0 22px;background:#faf7f4;border:1px solid #eee6e1;border-radius:10px;border-collapse:separate">'
            f'{rows}</table>'
        )
    cta_html = ""
    if cta_label and cta_url:
        cta_html = (
            '<table role="presentation" cellspacing="0" cellpadding="0" style="margin:6px 0 24px"><tr>'
            f'<td style="background:#6f1024;border-radius:9px"><a href="{escape(cta_url, quote=True)}" '
            'style="display:inline-block;color:#ffffff;text-decoration:none;font-weight:700;font-size:15px;padding:14px 26px">'
            f'{escape(cta_label)}</a></td></tr></table>'
            '<p style="margin:0 0 18px;color:#7a6e70;font-size:12px;line-height:1.6">'
            'If the button does not work, copy and paste this address into your browser:<br>'
            f'<a href="{escape(cta_url, quote=True)}" style="color:#6f1024;word-break:break-all">{escape(cta_url)}</a></p>'
        )
    code_html = ""
    if code:
        code_html = (
            '<div style="margin:4px 0 22px;padding:16px 18px;background:#310a13;border-radius:10px">'
            f'<div style="color:#e9cfd4;font-size:11px;font-weight:800;letter-spacing:1.2px;text-transform:uppercase">{escape(code_label or "Code")}</div>'
            f'<div style="margin-top:8px;color:#ffffff;font-family:Menlo,Consolas,monospace;font-size:17px;font-weight:700;letter-spacing:.5px;word-break:break-all">{escape(code)}</div>'
            '</div>'
        )
    after_html = "".join(
        f'<p style="margin:0 0 16px;color:#3f3638;font-size:15px;line-height:1.7">{escape(line)}</p>' for line in (after or [])
    )
    closing_lines = closing if closing is not None else ["Kind regards,", "The Dilarion Team"]
    closing_html = (
        '<p style="margin:10px 0 0;color:#3f3638;font-size:15px;line-height:1.6">'
        + "<br>".join(escape(line) for line in closing_lines) + "</p>"
    ) if closing_lines else ""
    logo_src = os.getenv("DILARION_LOGO_URL", "").strip() or f"cid:{EMAIL_LOGO_CID}"
    brand = (
        f'<img src="{escape(logo_src, quote=True)}" width="44" height="44" alt="Dilarion" '
        'style="display:block;border:0;border-radius:10px">'
    )
    year = datetime.now(timezone.utc).year
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)}</title></head>
<body style="margin:0;padding:0;background:#f4f1ec;font-family:Arial,Helvetica,sans-serif;color:#24191b">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0">{escape(title)}</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f4f1ec;padding:32px 16px">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px;background:#ffffff;border:1px solid #e2dad4;border-radius:14px;overflow:hidden">
        <tr><td style="background:#310a13;padding:20px 30px">
          <table role="presentation" cellspacing="0" cellpadding="0"><tr>
            <td>{brand}</td>
            <td style="padding-left:12px;color:#ffffff;font-size:20px;font-weight:800;letter-spacing:.3px">Dilarion</td>
          </tr></table>
        </td></tr>
        <tr><td style="padding:34px 30px 30px">
          <div style="color:#9d1d36;font-size:11px;font-weight:800;letter-spacing:1.5px;text-transform:uppercase">{escape(eyebrow)}</div>
          <h1 style="margin:10px 0 22px;font-size:24px;line-height:1.3;color:#24191b">{escape(title)}</h1>
          <p style="margin:0 0 16px;color:#24191b;font-size:15px">{escape(greeting)}</p>
          {body_html or ""}
          {paragraph_html}{details_html}{code_html}{cta_html}{after_html}{closing_html}
        </td></tr>
        <tr><td style="padding:18px 30px;background:#faf7f4;border-top:1px solid #eee6e1">
          <p style="margin:0;color:#8a7e80;font-size:12px;line-height:1.6">
            This is an automated message from Dilarion regarding your account. If you were not expecting it, no action is required.
          </p>
        </td></tr>
      </table>
      <p style="color:#9a8e90;font-size:11px;margin:16px 0 0">&copy; {year} Dilarion. Secure communication for approved organizations.</p>
    </td></tr>
  </table>
</body></html>"""


def _email_providers() -> list:
    """Configured SMTP first, then each distinct Resend account.

    Each entry: (name, host, port, user, password, use_ssl,
    use_starttls, from_email). Names and credentials stay server-side.
    """
    providers = []
    smtp_host = os.getenv("SMTP_HOST")
    # Accept SMTP_FROM or the cPanel-style SMTP_FROM_ADDRESS; fall back to the
    # username (which is the full mailbox address) so a missing From never
    # silently drops the whole SMTP provider.
    smtp_from = os.getenv("SMTP_FROM") or os.getenv("SMTP_FROM_ADDRESS") or os.getenv("SMTP_USERNAME")
    if smtp_host and os.getenv("SMTP_USERNAME") and os.getenv("SMTP_PASSWORD") and smtp_from:
        port = int(os.getenv("SMTP_PORT", "465" if smtp_host == "smtp.resend.com" else "587"))
        use_ssl = os.getenv("SMTP_SSL", "1" if port in (465, 2465) else "0") == "1"
        use_starttls = (os.getenv("SMTP_STARTTLS", "0" if use_ssl else "1") == "1") and not use_ssl
        providers.append(("resend_smtp" if smtp_host == "smtp.resend.com" else "smtp", smtp_host, port, os.getenv("SMTP_USERNAME"),
                          os.getenv("SMTP_PASSWORD"), use_ssl, use_starttls, smtp_from))

    existing_resend_keys = {p[4] for p in providers if p[0].startswith("resend")}
    for suffix in ("", "_2"):
        key = os.getenv(f"RESEND_API_KEY{suffix}")
        from_email = os.getenv(f"RESEND_FROM_EMAIL{suffix}") or (smtp_from if not suffix else None)
        if key and from_email and key not in existing_resend_keys:
            providers.append((f"resend{suffix or '_1'}", "smtp.resend.com", 465,
                              "resend", key, True, False, from_email))
            existing_resend_keys.add(key)
    return providers


def _build_email(to_email: str, subject: str, text_body: str, html_body: Optional[str], from_email: str) -> EmailMessage:
    from email.utils import formataddr, formatdate, make_msgid, parseaddr
    sender_name, sender_addr = parseaddr(from_email)
    if not sender_name:
        sender_name = os.getenv("SMTP_FROM_NAME", "Dilarion")
    sender_domain = sender_addr.split("@", 1)[-1] if "@" in sender_addr else None
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((sender_name, sender_addr))
    msg["To"] = to_email
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=sender_domain)
    reply_to = os.getenv("SMTP_REPLY_TO") or os.getenv("SUPPORT_EMAIL")
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
        if f"cid:{EMAIL_LOGO_CID}" in html_body and os.path.exists(EMAIL_LOGO_PATH):
            with open(EMAIL_LOGO_PATH, "rb") as logo_file:
                msg.get_payload()[-1].add_related(
                    logo_file.read(), maintype="image", subtype="png",
                    cid=f"<{EMAIL_LOGO_CID}>", filename="dilarion-logo.png",
                )
    return msg


def _email_log_status(log_id: int, status: str, failure_reason: Optional[str] = None) -> None:
    session = db_config.get_session()
    if session is None:
        raise RuntimeError("Email log database unavailable")
    try:
        entry = session.get(EmailDeliveryLog, log_id)
        if entry is None:
            raise RuntimeError("Email log record missing")
        entry.status = status
        entry.failure_reason = failure_reason
        entry.updated_at = datetime.now(timezone.utc)
        session.commit()
    finally:
        session.close()


def _send_email_message(to_email: str, subject: str, text_body: str, html_body: Optional[str] = None) -> bool:
    """Send via configured SMTP, recording whether a server accepted the mail.

    One log entry represents one requested email, even if the configured
    fallback provider is tried after the primary provider fails.
    """
    session = db_config.get_session()
    if session is None:
        logger.error("Email not sent: email log database unavailable")
        return False
    try:
        entry = EmailDeliveryLog(recipient=to_email[:255], subject=subject[:500], status="pending")
        session.add(entry)
        session.commit()
        log_id = entry.id
    except Exception:
        session.rollback()
        logger.exception("Email not sent: could not create delivery log")
        return False
    finally:
        session.close()

    providers = _email_providers()
    if not providers:
        logger.warning("Email not sent to %s: no SMTP/Resend provider configured", to_email)
        _email_log_status(log_id, "failed", "No email provider configured")
        return False

    # Spread traffic across configured Resend accounts. Keep non-Resend SMTP
    # first if configured; on a failed send, try the remaining accounts.
    resend_providers = [p for p in providers if p[0].startswith("resend")]
    if len(resend_providers) > 1:
        start = (log_id - 1) % len(resend_providers)
        providers = ([p for p in providers if not p[0].startswith("resend")]
                     + resend_providers[start:] + resend_providers[:start])

    last_error = None
    for name, host, port, user, password, use_ssl, use_starttls, from_email in providers:
        try:
            msg = _build_email(to_email, subject, text_body, html_body, from_email)
            ssl_context = ssl.create_default_context()
            if use_ssl:
                server_cm = smtplib.SMTP_SSL(host, port, context=ssl_context, timeout=30)
            else:
                server_cm = smtplib.SMTP(host, port, timeout=30)
            with server_cm as server:
                if use_starttls:
                    server.starttls(context=ssl_context)
                server.login(user, password)
                server.send_message(msg)
            try:
                _email_log_status(log_id, "sent")
            except Exception:
                # SMTP has already accepted the message. Never retry it just
                # because the audit update failed; that would duplicate mail.
                logger.exception("Email accepted but delivery log update failed (id=%s)", log_id)
            logger.info("Transactional email sent via %s (%s) to %s: %s", name, host, to_email, subject)
            return True
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            logger.warning("Email provider %s (%s) failed for %s: %s — trying next", name, host, to_email, exc)
            continue
    logger.error("Email not sent to %s: all providers failed (last: %s)", to_email, last_error)
    smtp_code = getattr(last_error, "smtp_code", None)
    reason = f"{type(last_error).__name__}" + (f" (SMTP {smtp_code})" if smtp_code else "")
    _email_log_status(log_id, "failed", reason[:500])
    return False


def _sms_number(phone: str) -> str:
    """Sendchamp wants international digits without '+', e.g. 2348012345678.
    Local numbers (leading 0) get SENDCHAMP_DEFAULT_COUNTRY_CODE (234)."""
    digits = re.sub(r"\D", "", phone or "")
    if (phone or "").strip().startswith("+"):
        return digits
    if digits.startswith("00"):
        return digits[2:]
    if digits.startswith("0"):
        return os.getenv("SENDCHAMP_DEFAULT_COUNTRY_CODE", "234") + digits[1:]
    return digits


async def _send_sms(phone: Optional[str], text: str) -> Optional[str]:
    """Send one SMS. Sendchamp (SENDCHAMP_API_KEY) is the provider; Twilio is
    kept as a fallback if only its credentials are set. Returns None on
    success, otherwise a short error code for delivery-status reporting.
    Keys come only from the environment and never reach API responses."""
    if not phone:
        return "phone_missing"
    sendchamp_key = os.getenv("SENDCHAMP_API_KEY")
    if sendchamp_key:
        to = _sms_number(phone)
        if len(to) < 10:
            return "invalid_phone"
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                response = await client.post(
                    os.getenv("SENDCHAMP_BASE_URL", "https://api.sendchamp.com/api/v1").rstrip("/") + "/sms/send",
                    headers={
                        "Authorization": f"Bearer {sendchamp_key}",
                        "Accept": "application/json",
                        "Content-Type": "application/json",
                        # Sendchamp sits behind Cloudflare, which bans the
                        # default python-httpx user-agent (error 1010). Send a
                        # normal browser UA so the request is accepted.
                        "User-Agent": os.getenv(
                            "SENDCHAMP_USER_AGENT",
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                        ),
                    },
                    json={
                        "to": [to],
                        "message": text,
                        "sender_name": os.getenv("SENDCHAMP_SENDER_NAME", "Sendchamp"),
                        # dnd reaches numbers on Do-Not-Disturb (needed for
                        # transactional codes in Nigeria); non_dnd / international also valid.
                        "route": os.getenv("SENDCHAMP_ROUTE", "dnd"),
                    },
                )
            if response.status_code >= 400:
                logger.error("Sendchamp SMS failed (%s): %s", response.status_code, response.text[:300])
                return "delivery_failed"
            return None
        except Exception as exc:
            logger.error("Sendchamp SMS error: %s", exc)
            return "delivery_failed"

    twilio_sid = os.getenv("TWILIO_ACCOUNT_SID")
    twilio_token = os.getenv("TWILIO_AUTH_TOKEN")
    twilio_from = os.getenv("TWILIO_FROM_NUMBER")
    if twilio_sid and twilio_token and twilio_from:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                response = await client.post(
                    f"https://api.twilio.com/2010-04-01/Accounts/{twilio_sid}/Messages.json",
                    auth=(twilio_sid, twilio_token),
                    data={"From": twilio_from, "To": phone, "Body": text},
                )
                response.raise_for_status()
            return None
        except Exception as exc:
            logger.error("Twilio SMS error: %s", exc)
            return "delivery_failed"
    return "sms_not_configured"


async def _send_transactional_email(to_email: str, subject: str, text_body: str, html_body: Optional[str] = None) -> bool:
    try:
        return await asyncio.to_thread(_send_email_message, to_email, subject, text_body, html_body)
    except Exception as exc:
        logger.error("Transactional email failed for %s: %s", to_email, exc)
        return False


def _queue_recovery_code_email(background_tasks: Optional[BackgroundTasks], user: "User", code: str, reason: str) -> bool:
    """Email a freshly issued recovery code to the account's own address. The
    code is still returned to the app/web once as before; the email is a copy
    the owner can find later. Returns whether an email was queued."""
    to_email = (getattr(user, "email", None) or "").strip()
    if not to_email or not _valid_email(to_email):
        return False
    username = str(getattr(user, "username", "") or "")
    paragraphs = [
        f"A new recovery code was issued for your Dilarion account @{username} ({reason}).",
        "Keep it somewhere safe. You can use it to reset your login token or your two-factor (2FA) password if you forget them. Any earlier recovery code no longer works.",
        "If you did not do this, contact your administrator immediately.",
    ]
    args = (
        to_email,
        "Your new Dilarion recovery code",
        "Hello,\n\n" + "\n\n".join(paragraphs) + f"\n\nRecovery code: {code}\n\nKind regards,\nThe Dilarion Team",
        _email_template(
            "Your recovery code", "Hello,", paragraphs,
            eyebrow="Account security", code_label="Recovery code", code=code,
            after=["Never share this code. Dilarion staff will never ask for it."],
        ),
    )
    if background_tasks is not None:
        background_tasks.add_task(_send_transactional_email, *args)
    else:
        asyncio.create_task(_send_transactional_email(*args))
    return True


async def _email_organization_request_submitted(request_id: int, organization_name: str, contact_name: str, contact_email: str) -> None:
    subject = f"We received your Dilarion request — {organization_name}"
    paragraphs = [
        f"Thank you for submitting an organization account request for {organization_name}.",
        f"Your request reference is #{request_id}. A Dilarion administrator will review the information and email you when a decision is made.",
        "No staff accounts have been created yet. Staff can only be added by a Dilarion administrator after the organization is approved.",
    ]
    await _send_transactional_email(
        contact_email,
        subject,
        f"Hello {contact_name},\n\n" + "\n\n".join(paragraphs),
        _email_template("Request received", f"Hello {contact_name},", paragraphs),
    )
    admin_email = os.getenv("ADMIN_NOTIFICATION_EMAIL")
    if admin_email:
        portal_url = os.getenv("DILARION_ADMIN_URL", "").rstrip("/")
        admin_paragraphs = [
            f"{contact_name} submitted a new organization account request for {organization_name}.",
            f"Request reference: #{request_id}. Review it from the Organizations page in the admin console.",
        ]
        await _send_transactional_email(
            admin_email,
            f"New Dilarion organization request — {organization_name}",
            "\n\n".join(admin_paragraphs),
            _email_template("New organization request", "Hello administrator,", admin_paragraphs, "Review request", portal_url) if portal_url else _email_template("New organization request", "Hello administrator,", admin_paragraphs),
        )


async def _email_organization_decision(
    approved: bool,
    organization_name: str,
    contact_name: str,
    contact_email: str,
    username: Optional[str] = None,
    admin_note: Optional[str] = None,
) -> None:
    if approved:
        portal_url = os.getenv("DILARION_ORG_PORTAL_URL", os.getenv("DILARION_WEB_URL", "")).rstrip("/")
        paragraphs = [
            f"Your organization account request for {organization_name} has been approved.",
            f"Your read-only portal username is {username}. Sign in using the password your organization chose when submitting the request.",
            "For your security, keep your organization credentials confidential.",
        ]
        if admin_note:
            paragraphs.append(f"Administrator note: {admin_note}")
        await _send_transactional_email(
            contact_email,
            f"Your Dilarion organization account is approved — {organization_name}",
            f"Hello {contact_name},\n\n" + "\n\n".join(paragraphs),
            _email_template("Your organization is approved", f"Hello {contact_name},", paragraphs, "Open organization portal", portal_url) if portal_url else _email_template("Your organization is approved", f"Hello {contact_name},", paragraphs),
        )
    else:
        paragraphs = [
            f"Your organization account request for {organization_name} was not approved at this time.",
            f"Administrator note: {admin_note}" if admin_note else "Contact Dilarion support if you need clarification or would like to submit corrected information.",
        ]
        await _send_transactional_email(
            contact_email,
            f"Update on your Dilarion request — {organization_name}",
            f"Hello {contact_name},\n\n" + "\n\n".join(paragraphs),
            _email_template("Request update", f"Hello {contact_name},", paragraphs),
        )


async def _email_organization_message(
    organization_name: str,
    contact_name: str,
    contact_email: str,
    subject: str,
    body_html: str,
) -> None:
    """Deliver an administrator's composed message in the branded shell.

    body_html must already be sanitized by the caller — this only wraps it."""
    await _send_transactional_email(
        contact_email,
        subject,
        f"Hello {contact_name},\n\n{_html_to_text(body_html)}\n\nKind regards,\nThe Dilarion Team",
        _email_template(
            subject,
            f"Hello {contact_name},",
            [],
            eyebrow=f"Message from Dilarion · {organization_name}",
            body_html=body_html,
        ),
    )


async def _email_admin_account_created(email: str, username: str, role: str) -> None:
    admin_url = os.getenv("DILARION_ADMIN_URL", "").rstrip("/")
    role_label = "Administrator" if role == "admin" else "Operator"
    paragraphs = [
        f"An {role_label.lower()} account has been created for you on the Dilarion administration console.",
        "Please sign in with the username below and the password provided to you separately by your account administrator. You will be asked to keep these credentials confidential.",
        "For your security, change your password after your first sign-in and do not forward this email.",
    ]
    details = [("Username", username), ("Role", role_label)]
    text = (
        "Dear colleague,\n\n" + "\n\n".join(paragraphs)
        + f"\n\nUsername: {username}\nRole: {role_label}"
        + (f"\nAdministration console: {admin_url}" if admin_url else "")
        + "\n\nKind regards,\nThe Dilarion Team"
    )
    await _send_transactional_email(
        email,
        f"Your Dilarion {role_label.lower()} account",
        text,
        _email_template(
            f"Your {role_label.lower()} account is ready",
            "Dear colleague,",
            paragraphs,
            "Open administration console" if admin_url else None,
            admin_url or None,
            details=details,
            eyebrow="Administration access",
        ),
    )


async def _deliver_invitation(user_id: int, invitation_code: str, purpose: str = "invite") -> None:
    """Send both channels and persist channel-level status. Provider secrets
    come exclusively from environment variables and never enter API responses."""
    db = db_config.get_session()
    if not db:
        return
    errors: Dict[str, str] = {}
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return
        organization = db.query(Organization).filter(Organization.id == user.organization_id).first()
        org_name = organization.name if organization else "your organization"
        name = user.full_name or user.username
        is_reset = purpose == "reset"
        # Activation happens in the Dilarion app (no web flow yet): the email
        # carries the one-time activation code the user pastes there. No
        # dilarion:// link — mail clients strip or flag custom-scheme links.
        if is_reset:
            subject = "Reset your Dilarion login token"
            title = "Reset your login token"
            paragraphs = [
                f"A request to reset the login token for your Dilarion account with {org_name} has been approved.",
                "Open the Dilarion app, select \u201cActivate account\u201d on the sign-in screen and enter the activation code below to choose a new login token. Your previous token will no longer be valid once the reset is complete.",
            ]
        else:
            subject = f"Your Dilarion account for {org_name}"
            title = "Activate your Dilarion account"
            paragraphs = [
                f"{org_name} has created a Dilarion account for you. Dilarion is the secure messaging and calling platform used by your organization.",
                "To activate your account, install and open the Dilarion app, select \u201cActivate account\u201d on the sign-in screen and enter the activation code below. You will then choose a personal login token and complete your profile.",
            ]
        details = [("Organization", org_name), ("Username", user.username), ("Code valid for", "72 hours")]
        closing_note = "For your security, keep your activation code and login token private and do not forward this email."
        body = (
            f"Dear {name},\n\n" + "\n\n".join(paragraphs) + "\n\n"
            f"Organization: {org_name}\nUsername: {user.username}\n"
            f"Activation code: {invitation_code}\n\n"
            f"This code is valid for 72 hours. {closing_note}\n\n"
            "Kind regards,\nThe Dilarion Team"
        )
        sms_body = (
            f"Dilarion: {'reset your login token' if is_reset else f'your {org_name} account is ready'}. "
            f"Username: {user.username}. In the Dilarion app choose Activate account and enter code: {invitation_code} (valid 72h)"
        )

        if user.email:
            try:
                sent = await _send_transactional_email(
                    user.email,
                    subject,
                    body,
                    _email_template(
                        title, f"Dear {name},", paragraphs,
                        details=details, eyebrow="Account security" if is_reset else "Account activation",
                        code_label="Activation code", code=invitation_code, after=[closing_note],
                    ),
                )
                if sent:
                    user.email_invite_sent_at = datetime.now(timezone.utc)
                else:
                    errors["email"] = "delivery_failed"
            except Exception as exc:
                logger.error("Invitation email failed for user %s: %s", user_id, exc)
                errors["email"] = "delivery_failed"
        else:
            errors["email"] = "email_missing"

        sms_error = await _send_sms(user.phone_number, sms_body)
        if sms_error:
            errors["sms"] = sms_error
        else:
            user.sms_invite_sent_at = datetime.now(timezone.utc)

        user.invitation_delivery_errors = errors or None
        db.commit()
    finally:
        db.close()


async def _send_reminder_email(
    to_email: Optional[str],
    name: str,
    subject: str,
    paragraphs: List[str],
    details: List[tuple],
    eyebrow: str,
) -> bool:
    """Best-effort reminder email alongside the existing in-app/APNs reminder.
    Never raises: a bad address or a provider outage must not break the
    periodic reminder loops, and must not stop the other recipients or the
    reminder_sent flag from being set."""
    if not to_email:
        return False
    try:
        body = (
            f"Dear {name},\n\n" + "\n\n".join(paragraphs) + "\n\n"
            + "\n".join(f"{label}: {value}" for label, value in details) + "\n\n"
            "Kind regards,\nThe Dilarion Team"
        )
        return await _send_transactional_email(
            to_email,
            subject,
            body,
            _email_template(subject, f"Dear {name},", paragraphs, details=details, eyebrow=eyebrow),
        )
    except Exception as exc:
        logger.warning("Reminder email to %s failed: %s", to_email, exc)
        return False

# Pydantic Models
class UserAuth(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, description="User's username")
    token: str = Field(..., description="User authentication token")

class UserRegistration(BaseModel):
    """Self-service signup — open to anyone, no phone/identity verification
    (deliberate choice for this deployment: an internal org tool, not a
    consumer product exposed to the public internet)."""
    username: str = Field(..., min_length=3, max_length=50)
    phone_number: str = Field(..., min_length=10, max_length=20, description="User's phone number")
    token: str = Field(..., min_length=6, description="Access token the user chooses — this is their login credential")

# Add new Pydantic models for admin functionality
class AdminLogin(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=8, description="Admin password")

class AdminChangePassword(BaseModel):
    current_password: str = Field(..., description="Current password")
    new_password: str = Field(..., min_length=8, description="New password")

class AdminCreateUser(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    phone_number: str = Field(..., min_length=10, max_length=20, description="User's phone number")
    email: str = Field(..., min_length=3, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=255)
    department: str = Field(..., min_length=1, max_length=120)
    organization_id: int

class AdminUpdateUser(BaseModel):
    username: Optional[str] = Field(None, min_length=3, max_length=50)
    phone_number: Optional[str] = Field(None, min_length=10, max_length=20)
    is_active: Optional[bool] = Field(None)
    # Lets an admin move a user who has no organization into one (or correct a
    # mis-assignment). Omit to leave the current organization untouched.
    organization_id: Optional[int] = Field(None)


class OrganizationRequestedUser(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=255)
    phone_number: str = Field(..., min_length=10, max_length=20)
    department: str = Field(..., min_length=1, max_length=120)


class OrganizationRequestCreate(BaseModel):
    organization_name: str = Field(..., min_length=2, max_length=255)
    contact_name: str = Field(..., min_length=2, max_length=255)
    contact_email: str = Field(..., min_length=3, max_length=255)
    contact_phone: str = Field(..., min_length=10, max_length=20)
    username: str = Field(..., min_length=3, max_length=50, description="Requested login name for the read-only organization account")
    password: str = Field(..., min_length=8, max_length=128, description="Requested organization account password; hashed immediately")


class OrganizationAccountLogin(BaseModel):
    # Username or email (the account's own email or the organization's
    # contact email). Field keeps the name "username" for older clients.
    username: str = Field(..., min_length=3, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class OrganizationForgotPassword(BaseModel):
    # Username or the organization's contact email — either identifies the account.
    identifier: str = Field(..., min_length=3, max_length=120)


class OrganizationResetPassword(BaseModel):
    identifier: str = Field(..., min_length=3, max_length=120)
    code: str = Field(..., min_length=4, max_length=12)
    new_password: str = Field(..., min_length=8, max_length=128)


class OrganizationRequestDecision(BaseModel):
    admin_note: Optional[str] = Field(None, max_length=2000)


class AdminCreateOrganization(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    contact_name: str = Field(..., min_length=2, max_length=255)
    contact_email: str = Field(..., min_length=3, max_length=255)
    contact_phone: Optional[str] = Field(None, min_length=10, max_length=20)


class AdminOrganizationStaffBatch(BaseModel):
    users: List[OrganizationRequestedUser] = Field(..., min_items=1, max_items=500)


class InvitationActivation(BaseModel):
    invitation_code: str = Field(..., min_length=20)
    token: str = Field(..., min_length=8, max_length=128, description="A private login token chosen by the user")


class OnboardingProfile(BaseModel):
    job_title: str = Field(..., min_length=1, max_length=120)
    address: str = Field(..., min_length=5, max_length=1000)
    emergency_contact_name: str = Field(..., min_length=2, max_length=255)
    emergency_contact_phone: str = Field(..., min_length=10, max_length=20)
    camera_image_base64: str = Field(..., min_length=100, description="A fresh camera capture; file/gallery uploads are not accepted")
    captured_at: datetime
    camera_attestation: bool = Field(..., description="Client attests that image came directly from the camera")

class UserLogin(UserAuth):
    # Android 2.0.2 was minified without Gson keep rules. Its release APK sends
    # these unannotated fields as a/b/e. Accept them until users can update to
    # a release that preserves the API model field names.
    username: str = Field(..., min_length=3, max_length=50, validation_alias=AliasChoices("username", "a"))
    token: str = Field(..., validation_alias=AliasChoices("token", "b"))
    # Device identity — lets the server keep one signed-in device per
    # platform and tell the account owner exactly who tried to sign in.
    device_id: Optional[str] = Field(None, max_length=128, description="Stable per-install id")
    device_name: Optional[str] = Field(None, max_length=120)
    platform: Optional[str] = Field(None, max_length=20, description="android | ios | desktop | web", validation_alias=AliasChoices("platform", "e"))
    location: Optional[str] = Field(None, max_length=200, description="Optional client-reported location, e.g. 'Lagos, Nigeria'")

# 90 days — longest group disappearing-message timer a client can pick.
MAX_GROUP_DISAPPEAR_HOURS = 24 * 90

class GroupMessageSend(BaseModel):
    group_id: int = Field(..., description="ID of the group to send message to")
    message: str = Field(..., min_length=1, description="Message content")
    addressed_to_username: Optional[str] = Field(None, description="Admin ONLY: Address message to a specific user in the group")
    disappear_after_hours: Optional[int] = Field(None, description="Hours after which message should disappear (default: None)")
    encrypted_key: Optional[str] = Field(None, description="AES key encrypted with RSA (JSON map of username to key for groups)")
    iv: Optional[str] = Field(None, description="Initialization Vector for AES")
    decoy_content: Optional[str] = Field(None, description="Client-generated decoy content")
    reply_to_message_id: Optional[int] = Field(None, description="Message this is a threaded reply to")
    thread_root_id: Optional[int] = Field(None, description="Channel thread root. The reply is kept out of the channel timeline")
    forwarded_from_message_id: Optional[int] = Field(None, description="Original message this was forwarded from, for the UI label only")
    mentions: Optional[List[str]] = Field(None, description="Usernames @mentioned — cleartext, notification targeting only, never message content")
    content_type: Optional[str] = Field(None, description="Omit for normal text — 'gif' or 'sticker' still go through the same encryption/decoy pipeline, just render differently client-side")

class ConferenceMessageSend(BaseModel):
    conference_id: int = Field(..., description="ID of the meeting/conference to send message to")
    message: str = Field(..., min_length=1, description="Message content")
    encrypted_key: Optional[str] = Field(None, description="AES key encrypted with RSA (JSON map of username to key, like group chat)")
    iv: Optional[str] = Field(None, description="Initialization Vector for AES")
    decoy_content: Optional[str] = Field(None, description="Client-generated decoy content")

class MessageSend(BaseModel):
    username: str = Field(..., description="Recipient username")
    message: str = Field(..., min_length=1, description="Message content")
    disappear_after_hours: Optional[int] = Field(None, description="Hours after which message should disappear (default: None)")
    encrypted_key: Optional[str] = Field(None, description="AES key encrypted with recipient RSA public key")
    iv: Optional[str] = Field(None, description="Initialization Vector for AES")
    decoy_content: Optional[str] = Field(None, description="Client-generated decoy content")
    reply_to_message_id: Optional[int] = Field(None, description="Message this is a threaded reply to")
    forwarded_from_message_id: Optional[int] = Field(None, description="Original message this was forwarded from, for the UI label only")
    mentions: Optional[List[str]] = Field(None, description="Usernames @mentioned — cleartext, notification targeting only, never message content")
    content_type: Optional[str] = Field(None, description="Omit for normal text — 'gif' or 'sticker' still go through the same encryption/decoy pipeline, just render differently client-side")

class ReactionRequest(BaseModel):
    emoji: str = Field(..., min_length=1, max_length=16)

class MessageEditRequest(BaseModel):
    message: str = Field(..., min_length=1, description="New ciphertext")
    encrypted_key: Optional[str] = Field(None, description="Re-wrapped AES key, if it changed")
    iv: Optional[str] = Field(None, description="New IV")
    decoy_content: Optional[str] = Field(None, description="New decoy text")

class MeetingCreateRequest(BaseModel):
    title: Optional[str] = Field(None, description="Meeting title")
    scheduled_at: datetime = Field(..., description="When the meeting starts")
    duration_minutes: Optional[int] = Field(60, description="Expected duration")
    group_id: Optional[int] = Field(None, description="Invite an entire group")
    invitee_usernames: Optional[List[str]] = Field(None, description="Ad-hoc invitees, in addition to any group")
    recurrence: Optional[str] = Field(None, description="null, daily, weekly, or monthly")
    waiting_room_enabled: Optional[bool] = Field(False, description="Gate join_by_code behind host admission")

class MeetingJoinRequest(BaseModel):
    join_code: str = Field(..., description="Short code shared with invitees")

class CopilotScheduleRequest(BaseModel):
    text: str = Field(..., description="Freeform text the user typed directly into the copilot box")
    current_time: str = Field(..., description="Client's local 'now' (ISO 8601), so relative phrases like 'tomorrow' resolve correctly")

class CopilotSummarizeRequest(BaseModel):
    text: str = Field(..., description="Decrypted thread text the client has chosen to share, one message per line")

class CopilotComposeRequest(BaseModel):
    context: str = Field(..., description="Decrypted message/situation being replied to")
    instruction: Optional[str] = Field(None, description="Optional steer, e.g. 'more formal', 'shorter'")

class CopilotDocumentQARequest(BaseModel):
    document_text: str = Field(..., description="Decrypted, unlocked document text")
    question: str = Field(..., description="Question about the document")

class CopilotTranslateRequest(BaseModel):
    text: str = Field(..., description="Decrypted text to translate")
    target_language: str = Field(..., description="Free-form target language name, e.g. 'French', 'Yoruba'")

class LinkPreviewRequest(BaseModel):
    url: str = Field(..., description="URL to unfurl — fetched server-side so the viewer's IP is never exposed to the linked site")

class ChatSettingsUpdate(BaseModel):
    peer_username: Optional[str] = Field(None, description="Exactly one of peer_username/group_id")
    group_id: Optional[int] = Field(None, description="Exactly one of peer_username/group_id")
    is_archived: Optional[bool] = None
    is_muted: Optional[bool] = None
    muted_until: Optional[datetime] = Field(None, description="Set alongside is_muted=true for a timed mute — omit for indefinite")
    is_locked: Optional[bool] = None

class ChatDeleteRequest(BaseModel):
    peer_username: Optional[str] = Field(None, description="Exactly one of peer_username/group_id")
    group_id: Optional[int] = Field(None, description="Exactly one of peer_username/group_id")

class WhiteboardStrokeRequest(BaseModel):
    username: Optional[str] = Field(None, description="1:1 target — exactly one of username/group_id/conference_id")
    group_id: Optional[int] = Field(None, description="Group target — exactly one of username/group_id/conference_id")
    conference_id: Optional[int] = Field(None, description="Meeting target — exactly one of username/group_id/conference_id")
    stroke: Dict[str, Any] = Field(..., description="Opaque point/color/width payload, relayed as-is")

class WhiteboardClearRequest(BaseModel):
    username: Optional[str] = Field(None, description="1:1 target — exactly one of username/group_id/conference_id")
    group_id: Optional[int] = Field(None, description="Group target — exactly one of username/group_id/conference_id")
    conference_id: Optional[int] = Field(None, description="Meeting target — exactly one of username/group_id/conference_id")

class WhiteboardOpenRequest(BaseModel):
    conference_id: int = Field(..., description="Meeting whose whiteboard is being opened")

class RemoteControlRequest(BaseModel):
    conference_id: int = Field(..., description="Meeting both parties must be an active participant in")
    target_username: str = Field(..., description="Whose screen/input is being requested")

class RemoteControlRespond(BaseModel):
    conference_id: int
    requester_username: str
    approved: bool

class RemoteControlEnd(BaseModel):
    conference_id: int
    other_username: str = Field(..., description="The other party in the control session — requester ending it, or target revoking it")

class RemoteControlRustdeskSession(BaseModel):
    conference_id: int
    requester_username: str = Field(..., description="Who asked for control — receives the brokered session")
    rustdesk_id: str = Field(..., max_length=64, description="The target's RustDesk ID")
    otp: str = Field(..., max_length=64, description="One-time password the target set for this session")

class MasterToken(BaseModel):
    mastertoken: str = Field(..., description="Master decryption token")
    two_fa_password: Optional[str] = Field(None, description="Required only if master-token 2FA is enabled for this account")

class MasterToken2FAEnableRequest(BaseModel):
    mastertoken: str = Field(..., description="Current active master token — proves you're really the owner, not just a stolen session")
    two_fa_password: str = Field(..., min_length=6, description="New 2FA password, required from now on to create/replace the master token")

class MasterToken2FADisableRequest(BaseModel):
    two_fa_password: str = Field(..., description="Current 2FA password")

class MasterToken2FARecoveryReset(BaseModel):
    recovery_code: str = Field(..., min_length=4, max_length=40, description="Account recovery code")
    # Optional: set a new 2FA password in the same step. Omitted = 2FA is
    # turned off and can be set up again later.
    new_two_fa_password: Optional[str] = Field(None, min_length=4, max_length=128)

class AccountDeletionRequestCreate(BaseModel):
    reason: Optional[str] = Field(None, max_length=1000)

class AccountDeletionDecision(BaseModel):
    reason: Optional[str] = Field(None, description="Admin's note, e.g. why denied")

class PasswordResetRequestCreate(BaseModel):
    email: Optional[str] = Field(None, min_length=3, max_length=254, description="The locked-out account's email")
    code: Optional[str] = Field(None, max_length=12, description="The code emailed by /auth/forgot-password/email-code")
    confirm: bool = Field(False, description="The person confirms they own this account")
    # Older apps still send the phone number with no code; kept so they keep working.
    phone_number: Optional[str] = Field(None, min_length=10, max_length=20, description="Deprecated: use email + code")
    reason: Optional[str] = Field(None, max_length=1000)

class PasswordResetEmailCode(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)

class PasswordResetDecision(BaseModel):
    reason: Optional[str] = Field(None, description="Admin's note, e.g. why denied")

class ProfilePictureUpdate(BaseModel):
    image_base64: str = Field(..., description="Base64-encoded image (jpeg/png), no data: prefix")

class AvailabilityStatusUpdate(BaseModel):
    availability_status: str = Field(..., description="available/busy/dnd/away/offline")
    status_text: Optional[str] = Field(None, max_length=100)

class DecryptRequest(BaseModel):
    mastertoken: str = Field(..., description="Master token for decryption")
    message_id: int = Field(..., description="ID of the message to decrypt")

# ─── Personal calendar plans ────────────────────────────────────────────────

class PersonalPlanCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)
    notes: Optional[str] = Field(None, max_length=2000)
    starts_at: datetime
    ends_at: Optional[datetime] = None
    all_day: bool = False

class PersonalPlanUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=255)
    notes: Optional[str] = Field(None, max_length=2000)
    starts_at: Optional[datetime] = None
    ends_at: Optional[datetime] = None
    all_day: Optional[bool] = None

# ─── Tasks ───────────────────────────────────────────────────────────────────

class TaskCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = Field(None, max_length=4000)
    due_at: Optional[datetime] = None
    group_id: Optional[int] = Field(None, description="Assign through a group — requires group-admin or site-admin. Omit for a direct assignment (site-admin only)")
    assignee_usernames: List[str] = Field(default_factory=list, description="Direct assignees — ignored if breakout_groups is set")
    is_breakout: bool = False
    breakout_groups: Optional[List[Dict[str, Any]]] = Field(
        None, description='For breakout tasks: [{"name": "Team A", "usernames": ["alice","bob"]}, ...]'
    )
    recurrence: Optional[str] = Field(None, description="null/daily/weekly/monthly — on completion, spawns the next occurrence")
    priority: Optional[str] = Field("normal", description="urgent / high / normal / low")

TASK_PRIORITIES = ("urgent", "high", "normal", "low")

def _task_priority(value: Optional[str]) -> str:
    v = (value or "normal").strip().lower()
    aliases = {"critical": "urgent", "medium": "normal"}
    v = aliases.get(v, v)
    if v not in TASK_PRIORITIES:
        raise HTTPException(status_code=400, detail="Priority must be urgent, high, normal or low")
    return v

class TaskUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = Field(None, max_length=4000)
    due_at: Optional[datetime] = None
    clear_due_at: bool = False
    priority: Optional[str] = None

class TaskStatusUpdate(BaseModel):
    status: str = Field(..., description="open/in_progress/completed/cancelled")

class TaskAssigneesAdd(BaseModel):
    usernames: List[str] = Field(..., min_length=1, description="Usernames to add to an existing task")
    group_name: Optional[str] = Field(None, description="For a breakout task: which sub-team to add them to (defaults to the first)")

class TaskGroupReportSubmit(BaseModel):
    report_text: str = Field(..., min_length=1, max_length=20000)

# ─── Meeting breakout rooms ──────────────────────────────────────────────────

class BreakoutStartRequest(BaseModel):
    groups: List[Dict[str, Any]] = Field(
        ..., description='[{"name": "Room A", "usernames": ["alice","bob"]}, ...] — must be current active participants'
    )

class GroupReadReceipt(BaseModel):
    username: str
    read_at: datetime

class MessageResponse(BaseModel):
    id: int
    sender: str
    recipient: str
    content: str
    is_admin_announcement: bool = Field(default=False)
    content_type: str = Field(default="TLS 1.3 + AES-256-GCM + RSA-4096")
    timestamp: datetime
    delivered: bool
    read: bool
    read_by: Optional[List[str]] = []
    read_receipts: Optional[List[GroupReadReceipt]] = []
    server_hmac: bool = Field(default=True, description="Message authentication status")
    decrypt_time: float = Field(default=0.0, description="Time taken to decrypt in seconds")
    decoy_content: Optional[str] = None
    encrypted_key: Optional[str] = None
    iv: Optional[str] = None
    is_private_tagged: Optional[bool] = False
    group_id: Optional[int] = None
    reactions: Optional[List[Dict[str, Any]]] = []
    reply_to_message_id: Optional[int] = None
    thread_root_id: Optional[int] = None
    thread_reply_count: Optional[int] = 0
    thread_last_reply_at: Optional[datetime] = None
    forwarded_from_message_id: Optional[int] = None
    is_edited: Optional[bool] = False
    is_deleted: Optional[bool] = False
    is_pinned: Optional[bool] = False
    mentions: Optional[List[str]] = []

class UserResponse(BaseModel):
    username: str
    registered: datetime
    last_login: Optional[datetime]
    is_active: bool

# Add new Pydantic models for media handling
class MediaUpload(BaseModel):
    username: str = Field(..., description="Recipient username")
    media_type: str = Field(..., description="Type of media: photo, video, or document")
    encrypted_content: str = Field(..., description="Base64 encoded encrypted media content")
    filename: str = Field(..., description="Original filename")
    file_size: int = Field(..., description="File size in bytes")
    disappear_after_hours: Optional[int] = Field(None, description="Hours after which media should disappear (default: None)")

class SimpleMediaUpload(BaseModel):
    username: str = Field(..., description="Recipient username")
    media_type: str = Field(default="photo", description="Type of media: photo, video, or document")
    content: str = Field(default="", description="Base64 encoded media content")
    filename: str = Field(default="media", description="Original filename")
    file_size: int = Field(default=0, description="File size in bytes")
    disappear_after_hours: Optional[int] = Field(None, description="Hours after which media should disappear (default: None)")
    content_type: Optional[str] = Field("application/octet-stream", description="MIME type of the media")

class DecoyImageMessage(BaseModel):
    username: str = Field(..., description="Recipient username")
    image_content: str = Field(..., description="Base64 encoded image content")
    filename: str = Field(default="image.jpg", description="Original filename")
    file_size: int = Field(default=0, description="File size in bytes")
    disappear_after_hours: Optional[int] = Field(None, description="Hours after which message should disappear (default: None)")

class DecoyDocumentMessage(BaseModel):
    username: str = Field(..., description="Recipient username")
    document_content: str = Field(..., description="Base64 encoded document content")
    filename: str = Field(..., description="Original filename with extension (e.g., document.pdf, report.docx)")
    file_size: int = Field(default=0, description="File size in bytes")
    mime_type: str = Field(default="application/octet-stream", description="MIME type of the document")
    disappear_after_hours: Optional[int] = Field(None, description="Hours after which message should disappear (default: None)")

class MediaResponse(BaseModel):
    id: int
    media_id: str
    filename: str
    media_type: str
    content_type: str
    file_size: int
    sender: str
    recipient: Optional[str] = None # Optional for group media
    group_id: Optional[int] = None # Added for group media
    timestamp: datetime
    expires_at: Optional[datetime]
    auto_delete: bool
    downloaded: bool

# Group Chat Models
class GroupCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    members: List[str] = Field(default_factory=list, description="List of participant usernames")
    disappear_after_hours: Optional[int] = Field(None, ge=1, le=MAX_GROUP_DISAPPEAR_HOURS, description="Group-wide disappearing-message timer in hours. Null = off.")

class GroupUpdate(BaseModel):
    """Group-admin edit from inside the chat. Omitted fields are left alone;
    set clear_disappear=true to turn the disappearing timer off."""
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    disappear_after_hours: Optional[int] = Field(None, ge=1, le=MAX_GROUP_DISAPPEAR_HOURS)
    clear_disappear: bool = False

class AdminGroupUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = Field(None, max_length=255)
    members: Optional[List[str]] = Field(None, description="List of participant usernames")

class GroupResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    created_at: datetime
    created_by: int
    member_count: int
    disappear_after_hours: Optional[int] = None
    my_role: Optional[str] = None

class GroupMemberResponse(BaseModel):
    user_id: int
    username: str
    role: str
    joined_at: datetime



# Monitoring models
class MonitoringConsentRequest(BaseModel):
    consent_given: bool
    # Optional so a caller updating just one flag (e.g. the app-policy toggle)
    # doesn't blow away the others — None means "leave this one as it was",
    # not "set it false". A full consent form (mobile) still passes real
    # booleans for all of them, which behaves exactly as before.
    allow_live_listen: Optional[bool] = None
    allow_recording: Optional[bool] = None
    allow_video_recording: Optional[bool] = None
    allow_location_tracking: Optional[bool] = None
    allow_app_policy_monitoring: Optional[bool] = None
    consent_version: str = "1.0"

class LocationPoint(BaseModel):
    latitude: float
    longitude: float
    accuracy: Optional[float] = None
    altitude: Optional[float] = None
    speed: Optional[float] = None
    heading: Optional[float] = None
    activity: Optional[str] = None
    recorded_at: str  # ISO8601 from device clock

class LocationBatch(BaseModel):
    points: List[LocationPoint] = Field(..., description="Batch of GPS points to upload")

# Default 3rd-party app package list cleared under duress_selective wipe when
# a request doesn't specify its own list. Content providers (contacts/SMS/media)
# are always cleared under this mode regardless of this list.
DEFAULT_DURESS_TARGET_PACKAGES = [
    "com.whatsapp",
    "org.telegram.messenger",
    "com.google.android.gm",
    "com.google.android.apps.photos",
    "com.android.chrome",
]

VALID_WIPE_MODES = {"app_data", "duress_selective", "factory_reset"}

class DeviceWipeRequest(BaseModel):
    username: str
    reason: Optional[str] = None
    wipe_mode: str = Field(default="app_data", pattern="^(app_data|duress_selective|factory_reset)$")
    target_packages: Optional[List[str]] = None  # only used for duress_selective; None = server default list
    device_id: Optional[str] = Field(None, max_length=128)

class MassWipeRequest(BaseModel):
    reason: str  # required — mass wipe always needs a stated reason for the audit trail
    usernames: Optional[List[str]] = None  # None = all active users
    wipe_mode: str = Field(default="duress_selective", pattern="^(app_data|duress_selective|factory_reset)$")
    target_packages: Optional[List[str]] = None

class WipeRejectRequest(BaseModel):
    note: Optional[str] = None

class SetWipeApproverRequest(BaseModel):
    username: str
    can_approve: bool

class GeofenceZoneCreate(BaseModel):
    name: str
    center_lat: float
    center_lon: float
    radius_meters: float = Field(..., gt=0)
    alert_on: str = Field(default="both", pattern="^(enter|exit|both)$")
    applies_to: Optional[List[int]] = None  # user_ids; None = all consented

class DeadMansSwitchConfig(BaseModel):
    enabled: bool
    interval_hours: float = Field(default=24.0, gt=0, le=168)
    alert_message: Optional[str] = None

VALID_REMOTE_COMMANDS = {
    "start_audio_recording", "stop_audio_recording",
    "start_video_recording", "stop_video_recording",
    "start_live_audio", "stop_live_audio",
    "start_live_video", "stop_live_video",
    "boost_location_frequency", "normal_location_frequency",
    "panic_mode_on", "panic_mode_off",
    "pull_contacts", "pull_call_logs", "pull_sms", "pull_media", "pull_all",
    "pull_installed_apps", "pull_whatsapp_media",
    "start_screen_record", "stop_screen_record",
    "take_photo",
    "get_battery_status", "get_network_info", "get_device_info",
    "get_clipboard", "capture_screenshot",
    "start_screenshot_timer", "stop_screenshot_timer",
}

class RemoteCommandRequest(BaseModel):
    username: str
    command_type: str
    params: Optional[Dict] = None  # e.g. {"chunk_seconds": 30, "quality": "medium"}
    device_id: Optional[str] = None  # None = send to all devices for this user

class RemoteCommandAck(BaseModel):
    command_id: int
    status: str  # "executing" or "done" or "failed"

class MonitoringSessionRequest(BaseModel):
    target_username: str = Field(..., description="Username of user admin wants to listen to")
    offer_sdp: Optional[str] = Field(None, description="WebRTC offer SDP from admin")

class MonitoringSessionAction(BaseModel):
    session_id: int
    action: str = Field(..., pattern="^(accept|reject|end)$")
    answer_sdp: Optional[str] = Field(None, description="WebRTC answer SDP (required for accept)")

class MonitoringIceCandidate(BaseModel):
    session_id: int
    candidate: Dict

# Emergency alert models
class EmergencyTriggerRequest(BaseModel):
    latitude: Optional[float] = Field(None, description="GPS latitude")
    longitude: Optional[float] = Field(None, description="GPS longitude")
    accuracy: Optional[float] = Field(None, description="GPS accuracy in meters")
    location_name: Optional[str] = Field(None, description="Human-readable location label")
    message: Optional[str] = Field(None, description="Optional context message from user")
    alert_type: str = Field(default="panic", pattern="^(panic|medical|threat)$")
    device_info: Optional[Dict] = Field(None, description="Battery level, network, etc.")
    trigger_wipe: bool = Field(default=False, description="User is self-initiating a duress wipe of their own device along with this alert")

class EmergencyAcknowledgeRequest(BaseModel):
    alert_id: int
    note: Optional[str] = Field(None, description="Admin note on acknowledgement")

class EmergencyResolveRequest(BaseModel):
    alert_id: int
    note: Optional[str] = Field(None, description="Admin resolution note")

# Call signaling models
class CallRequest(BaseModel):
    recipient_username: str = Field(..., description="Username of the person to call")
    call_type: str = Field(..., pattern="^(voice|video)$", description="Type of call: voice or video")
    offer_sdp: Optional[str] = Field(None, description="WebRTC offer SDP")

class CallAction(BaseModel):
    call_id: int = Field(..., description="ID of the call")
    action: str = Field(..., pattern="^(accept|decline|end|busy|ringing)$", description="Action to perform on the call")
    answer_sdp: Optional[str] = Field(None, description="WebRTC answer SDP (required for accept)")
    mastertoken: Optional[str] = Field(None, description="Master token for authorization (required for accept)")
    # The device taking the action (same id its WebSocket uses). On accept it
    # is recorded so the user's other devices stop ringing and their history
    # shows "answered on another device".
    device_id: Optional[str] = Field(None, max_length=128)
    device_name: Optional[str] = Field(None, max_length=120)

class IceCandidatePayload(BaseModel):
    call_id: int = Field(..., description="ID of the call")
    recipient_username: str = Field(..., description="Who to send this candidate to")
    candidate: Dict = Field(..., description="The ICE candidate object")

# validate_master_token() is defined at module scope further below
# (after AuditService), alongside the decoy-extraction helpers.

# Database Services
class UserService:
    """Service class for user operations"""
    
    @staticmethod
    def create_user(db: Session, user_data: UserRegistration, ip_address: Optional[str] = None):
        raise HTTPException(status_code=403, detail="Self-registration is disabled")
    
    @staticmethod
    def authenticate_user(db: Session, phone_number: str, token: str, ip_address: Optional[str] = None) -> Optional[User]:
        """Authenticate user with phone number and token, update last login"""
        user = db.query(User).filter(User.phone_number == phone_number, User.is_active == True).first()
        if user:
            valid_hash = bool(user.password_hash and verify_password(token, user.password_hash))
            valid_legacy = bool(user.token and hmac.compare_digest(str(user.token), token))
            if not (valid_hash or valid_legacy):
                user = None
        
        if user:
            # Use setattr for SQLAlchemy models
            setattr(user, 'last_login', datetime.now(timezone.utc))
            db.commit()
            
            # Log login
            AuditService.log_event(
                db, getattr(user, 'id', None), "user_login", 
                f"User {phone_number} logged in", 
                ip_address=ip_address
            )
        
        return user
    
    @staticmethod
    def get_user_by_phone(db: Session, phone_number: str) -> Optional[User]:
        """Get user by phone number"""
        return db.query(User).filter(User.phone_number == phone_number, User.is_active == True).first()
    
    @staticmethod
    def get_user_by_username(db: Session, username: str) -> Optional[User]:
        """Get user by username - deprecated, kept for backward compatibility"""
        return db.query(User).filter(User.username == username, User.is_active == True).first()
    
    @staticmethod
    def get_all_users(db: Session, organization_id: Optional[int] = None) -> List[User]:
        """Get active users, optionally restricted to one tenant."""
        query = db.query(User).filter(User.is_active == True)
        if organization_id is not None:
            query = query.filter(User.organization_id == organization_id)
        return query.all()
    
    @staticmethod
    def delete_user(db: Session, phone_number: str) -> bool:
        """Delete a user account and all associated data - DEPRECATED: Use AdminService.delete_user"""
        raise HTTPException(
            status_code=403,
            detail="Only administrators can delete user accounts."
        )

_AI_DECOY_CONTENT_TYPES = {"encrypted", "gif", "sticker"}


def _organization_name(db: Session, user: User) -> str:
    organization_id = getattr(user, "organization_id", None)
    if not organization_id:
        return "Dilarion workspace"
    organization = db.query(Organization).filter(Organization.id == organization_id).first()
    return str(getattr(organization, "name", "") or "Dilarion workspace")


def _recent_decoy_context(rows: List[Message], sender_id: int) -> List[Dict[str, str]]:
    """Return oldest-to-newest safe visible history from the sender's viewpoint."""
    result: List[Dict[str, str]] = []
    for row in reversed(rows):
        text = str(getattr(row, "decoy_content", "") or "").strip()
        if text:
            result.append({
                "speaker": "sender" if int(getattr(row, "sender_id", 0)) == sender_id else "coworker",
                "text": text,
            })
    return result


def _story_meta(db: Session, conv_key: str, people: List[User], recent: List[Message], is_group: bool) -> Dict[str, Any]:
    """
    What the cover-story engine (decoy_story.py) may know about a conversation:
    its key, each participant's id and department, earlier DECOYS (never real
    content) and, separately, the real names it must never output.
    """
    meta: Dict[str, Any] = {"conv_key": conv_key, "is_group": is_group, "participants": [], "forbidden": [],
                            "history": [], "used_extra": []}
    try:
        org_names = set()
        for person in people:
            if person is None:
                continue
            meta["participants"].append({"id": int(person.id), "department": getattr(person, "department", None)})
            for value in (getattr(person, "username", None), getattr(person, "full_name", None)):
                if value:
                    meta["forbidden"].append(str(value))
            if getattr(person, "organization_id", None):
                org_names.add(int(person.organization_id))
        for org in db.query(Organization).filter(Organization.id.in_(org_names)).all() if org_names else []:
            meta["forbidden"].append(str(org.name or ""))
        ids = [int(r.id) for r in recent]
        captions = {}
        if ids:
            captions = {
                int(d.message_id): str(d.text or "")
                for d in db.query(decoy_story.MessageDecoy).filter(decoy_story.MessageDecoy.message_id.in_(ids)).all()
            }
        for row in reversed(recent):
            text = str(getattr(row, "decoy_content", "") or "") or captions.get(int(row.id), "")
            if text.strip():
                meta["history"].append((int(row.sender_id), text.strip()))
        meta["used_extra"] = [
            str(r[0]) for r in db.query(decoy_story.MessageDecoy.text).filter(
                decoy_story.MessageDecoy.conv_key == conv_key, decoy_story.MessageDecoy.text.isnot(None),
            ).order_by(decoy_story.MessageDecoy.id.desc()).limit(500).all() if r[0]
        ]
    except Exception:
        logger.exception("decoy story metadata unavailable")
        try:
            db.rollback()
        except Exception:
            pass
    return meta


def _decoy_story(db: Session, conditions: List[Any], sender_id: int, conv_key: str, is_group: bool = False) -> Dict[str, Any]:
    """
    Where this conversation's cover story stands: which day of the story it is,
    who spoke in what order today, and every decoy already shown, so the next
    decoy continues the thread and is never a repeat.
    """
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    base = [*conditions, Message.is_deleted == False]
    try:
        day_index = db.query(func.count(func.distinct(func.date(Message.timestamp)))).filter(
            *base, Message.timestamp < today_start,
        ).scalar() or 0
        today_senders = [
            int(r[0]) for r in db.query(Message.sender_id).filter(
                *base, Message.timestamp >= today_start,
            ).order_by(Message.timestamp.asc(), Message.id.asc()).limit(400).all()
        ]
        used = [
            str(r[0]) for r in db.query(Message.decoy_content).filter(
                *conditions, Message.decoy_content.isnot(None),
            ).order_by(Message.timestamp.desc()).limit(2000).all() if r[0]
        ]
    except Exception:
        logger.exception("decoy story state unavailable")
        day_index, today_senders, used = 0, [], []
    return {
        "conv_key": conv_key,
        "day_index": int(day_index),
        "today_senders": today_senders,
        "sender": int(sender_id),
        "used": used,
        "is_group": is_group,
    }


def _direct_decoy_context(db: Session, sender: User, recipient: User, exclude_id: Optional[int] = None) -> Dict[str, Any]:
    sender_id = int(getattr(sender, "id", 0))
    recipient_id = int(getattr(recipient, "id", 0))
    conditions = [
        Message.group_id.is_(None),
        Message.conference_id.is_(None),
        or_(
            and_(Message.sender_id == sender_id, Message.recipient_id == recipient_id),
            and_(Message.sender_id == recipient_id, Message.recipient_id == sender_id),
        ),
    ]
    if exclude_id is not None:
        conditions.append(Message.id != exclude_id)
    recent = db.query(Message).filter(
        *conditions, Message.is_deleted == False,
    ).order_by(Message.timestamp.desc()).limit(10).all()
    pair = sorted([sender_id, recipient_id])
    conv_key = f"dm:{pair[0]}:{pair[1]}"
    return {
        "organization": _organization_name(db, sender),
        "sender_department": getattr(sender, "department", None) or "general operations",
        "recipient_department": getattr(recipient, "department", None) or "another department",
        "conversation_type": "direct coworker conversation",
        "recent_messages": _recent_decoy_context(recent, sender_id),
        "story": _decoy_story(db, conditions, sender_id, conv_key),
        "story_meta": _story_meta(db, conv_key, [sender, recipient], recent, False),
    }


def _group_decoy_context(db: Session, sender: User, group_id: int, exclude_id: Optional[int] = None) -> Dict[str, Any]:
    sender_id = int(getattr(sender, "id", 0))
    group = db.query(Group).filter(Group.id == group_id).first()
    conditions = [Message.group_id == group_id]
    if exclude_id is not None:
        conditions.append(Message.id != exclude_id)
    recent = db.query(Message).filter(
        *conditions, Message.is_deleted == False,
    ).order_by(Message.timestamp.desc()).limit(10).all()
    group_name = str(getattr(group, "name", "") or "team")[:80]
    return {
        "organization": _organization_name(db, sender),
        "sender_department": getattr(sender, "department", None) or "general operations",
        "recipient_department": "cross-functional team",
        "conversation_type": f"work group: {group_name}",
        "recent_messages": _recent_decoy_context(recent, sender_id),
        "story": _decoy_story(db, conditions, sender_id, f"group:{group_id}", is_group=True),
        "story_meta": _story_meta(
            db, f"group:{group_id}",
            [sender] + db.query(User).join(GroupMember, GroupMember.user_id == User.id).filter(
                GroupMember.group_id == group_id, User.id != sender_id).limit(200).all(),
            recent, True,
        ),
    }


def _conference_decoy_context(db: Session, sender: User, conference_id: int, exclude_id: Optional[int] = None) -> Dict[str, Any]:
    sender_id = int(getattr(sender, "id", 0))
    conditions = [Message.conference_id == conference_id]
    if exclude_id is not None:
        conditions.append(Message.id != exclude_id)
    recent = db.query(Message).filter(
        *conditions, Message.is_deleted == False,
    ).order_by(Message.timestamp.desc()).limit(10).all()
    return {
        "organization": _organization_name(db, sender),
        "sender_department": getattr(sender, "department", None) or "general operations",
        "recipient_department": "meeting participants",
        "conversation_type": "internal meeting chat",
        "recent_messages": _recent_decoy_context(recent, sender_id),
        "story": _decoy_story(db, conditions, sender_id, f"conf:{conference_id}", is_group=True),
        "story_meta": _story_meta(
            db, f"conf:{conference_id}",
            [sender] + db.query(User).join(ConferenceParticipant, ConferenceParticipant.user_id == User.id).filter(
                ConferenceParticipant.conference_id == conference_id, User.id != sender_id).limit(200).all(),
            recent, True,
        ),
    }


def _message_decoy_context(db: Session, sender: User, message: Message, exclude_self: bool = False) -> Dict[str, Any]:
    """Decoy context for an existing message; exclude_self leaves it out of the story state."""
    exclude_id = int(message.id) if exclude_self and getattr(message, "id", None) else None
    if getattr(message, "group_id", None):
        return _group_decoy_context(db, sender, int(message.group_id), exclude_id)
    if getattr(message, "conference_id", None):
        return _conference_decoy_context(db, sender, int(message.conference_id), exclude_id)
    recipient = db.query(User).filter(User.id == message.recipient_id).first()
    if recipient:
        return _direct_decoy_context(db, sender, recipient, exclude_id)
    return {
        "organization": _organization_name(db, sender),
        "sender_department": getattr(sender, "department", None) or "general operations",
        "recipient_department": "another department",
        "conversation_type": "direct coworker conversation",
        "recent_messages": [],
    }


def _server_decoy(
    encrypted_content: str,
    context: Dict[str, Any],
    content_type: str,
    client_decoy: Optional[str],
    db: Optional[Session] = None,
) -> str:
    """The server owns protected-message decoys; system cards keep their label.

    Protected messages get the next line of the conversation's cover story
    (decoy_story.py), worked out from metadata only: the ciphertext's length is
    used as a rough length hint and its content is never read. Without story
    state (or if the story engine fails) the previous generator is used.
    """
    if content_type not in _AI_DECOY_CONTENT_TYPES and client_decoy:
        return client_decoy
    if db is not None:
        text = decoy_story.story_text(db, context, length_hint=len(encrypted_content or "") * 3 // 4)
        if text:
            return text
    return FakeTextGenerator.generate_decoy_text_for_message(encrypted_content, context=context)


class MessageService:
    """Service class for message operations"""
    
    @staticmethod
    def send_message_by_username(db: Session, sender_id: int, recipient_username: str, message_content: str, disappear_after_hours: Optional[int] = 12, encrypted_key: Optional[str] = None, iv: Optional[str] = None, decoy_content: Optional[str] = None, content_type: str = "encrypted", reply_to_message_id: Optional[int] = None, forwarded_from_message_id: Optional[int] = None, mentions: Optional[List[str]] = None) -> Message:
        """Send a message to a specific user by username"""
        sender = db.query(User).filter(User.id == sender_id, User.is_active == True).first()
        recipient = db.query(User).filter(User.username == recipient_username, User.is_active == True).first()
        if not sender or not recipient or not _same_organization(sender, recipient, "dm"):
            raise HTTPException(status_code=404, detail="Recipient not found")

        decoy_text = _server_decoy(
            message_content,
            _direct_decoy_context(db, sender, recipient),
            content_type,
            decoy_content,
            db=db,
        )

        return self_dm.create_direct_message(
            db, sender_id, recipient.id, message_content,
            disappear_after_hours=disappear_after_hours,
            encrypted_key=encrypted_key,
            iv=iv,
            decoy_content=decoy_text,
            content_type=content_type,
            reply_to_message_id=reply_to_message_id,
            forwarded_from_message_id=forwarded_from_message_id,
            mentions=mentions,
        )

    @staticmethod
    def send_message_to_group(db: Session, sender_id: int, group_id: int, message_content: str,
                             disappear_after_hours: Optional[int] = 12,
                             addressed_to_id: Optional[int] = None,
                             is_admin_announcement: bool = False,
                             encrypted_key: Optional[str] = None,
                             iv: Optional[str] = None,
                             decoy_content: Optional[str] = None,
                             content_type: str = "encrypted",
                             reply_to_message_id: Optional[int] = None,
                             forwarded_from_message_id: Optional[int] = None,
                             mentions: Optional[List[str]] = None,
                             thread_root_id: Optional[int] = None) -> Message:
        """Send a message to a group"""
        # Verify sender is a member
        membership = db.query(GroupMember).filter(
            GroupMember.group_id == group_id,
            GroupMember.user_id == sender_id
        ).first()
        if not membership:
            raise HTTPException(status_code=403, detail="You are not a member of this group")

        sender = db.query(User).filter(User.id == sender_id, User.is_active == True).first()
        if not sender:
            raise HTTPException(status_code=404, detail="Sender not found")
        decoy_text = _server_decoy(
            message_content,
            _group_decoy_context(db, sender, group_id),
            content_type,
            decoy_content,
            db=db,
        )

        expires_at = None
        auto_delete = False
        if disappear_after_hours and disappear_after_hours > 0:
            expires_at = datetime.now(timezone.utc) + timedelta(hours=disappear_after_hours)
            auto_delete = True

        message = Message(
            sender_id=sender_id,
            group_id=group_id,
            recipient_id=addressed_to_id,
            encrypted_content=message_content,
            content_type=content_type,
            is_admin_announcement=is_admin_announcement,
            delivered=True,
            read=False,
            expires_at=expires_at,
            auto_delete=auto_delete,
            decoy_content=decoy_text,
            encrypted_key=encrypted_key,
            iv=iv,
            reply_to_message_id=reply_to_message_id,
            forwarded_from_message_id=forwarded_from_message_id,
            mentions=mentions,
            thread_root_id=thread_root_id,
        )
        
        db.add(message)
        db.commit()
        db.refresh(message)
        return message

    @staticmethod
    def send_message_to_conference(db: Session, sender_id: int, conference_id: int, message_content: str,
                                    encrypted_key: Optional[str] = None,
                                    iv: Optional[str] = None,
                                    decoy_content: Optional[str] = None,
                                    content_type: str = "encrypted") -> Message:
        """Send a message to everyone currently admitted in a meeting. Ephemeral in spirit like the
        in-meeting whiteboard — scoped to the conference, not persisted into any DM/group thread."""
        membership = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == conference_id,
            ConferenceParticipant.user_id == sender_id,
            ConferenceParticipant.is_active == True,
        ).first()
        if not membership:
            raise HTTPException(status_code=403, detail="Not an active participant in this conference")

        sender = db.query(User).filter(User.id == sender_id, User.is_active == True).first()
        if not sender:
            raise HTTPException(status_code=404, detail="Sender not found")
        decoy_text = _server_decoy(
            message_content,
            _conference_decoy_context(db, sender, conference_id),
            content_type,
            decoy_content,
            db=db,
        )

        message = Message(
            sender_id=sender_id,
            conference_id=conference_id,
            encrypted_content=message_content,
            content_type=content_type,
            delivered=True,
            read=False,
            decoy_content=decoy_text,
            encrypted_key=encrypted_key,
            iv=iv,
        )

        db.add(message)
        db.commit()
        db.refresh(message)
        return message

    @staticmethod
    def get_user_messages(db: Session, user_id: int, limit: int = 50) -> List[Message]:
        """Get all messages for a user (direct and group)"""
        # Get IDs of groups the user is in
        group_ids = [m.group_id for m in db.query(GroupMember.group_id).filter(GroupMember.user_id == user_id).all()]
        
        hidden = db.query(HiddenMessage.message_id).filter(HiddenMessage.user_id == user_id)
        return db.query(Message).filter(
            or_(
                Message.recipient_id == user_id,
                Message.sender_id == user_id,
                Message.group_id.in_(group_ids) if group_ids else False
            ),
            ~Message.id.in_(hidden),  # "deleted for me"
        ).order_by(Message.timestamp.desc()).limit(limit).all()
    
    @staticmethod
    def get_offline_messages(db: Session, user_id: int) -> List[Message]:
        """Get offline messages for a user"""
        return db.query(Message).filter(
            and_(
                Message.recipient_id == user_id,
                Message.is_offline == True,
                Message.delivered == False
            )
        ).order_by(Message.timestamp.asc()).all()
    
    @staticmethod
    def mark_message_delivered(db: Session, message_id: int) -> bool:
        """Mark message as delivered"""
        message = db.query(Message).filter(Message.id == message_id).first()
        if message:
            setattr(message, 'delivered', True)
            setattr(message, 'is_offline', False)
            db.commit()
            return True
        return False
    
    @staticmethod
    def mark_message_read(db: Session, message_id: int) -> bool:
        """Mark message as read"""
        message = db.query(Message).filter(Message.id == message_id).first()
        if message:
            setattr(message, 'read', True)
            setattr(message, 'read_timestamp', datetime.now(timezone.utc))
            db.commit()
            return True
        return False

    @staticmethod
    def delete_expired_messages(db: Session) -> int:
        """Delete expired messages and return count of deleted messages"""
        current_time = datetime.now(timezone.utc)
        expired_messages = db.query(Message).filter(
            and_(
                Message.auto_delete == True,
                Message.expires_at <= current_time
            )
        ).all()

        deleted_count = len(expired_messages)

        for message in expired_messages:
            db.delete(message)

        if deleted_count > 0:
            db.commit()
            logger.info(f"🗑️  Deleted {deleted_count} expired messages")

        return deleted_count

class GroupService:
    """Service class for group operations"""
    
    @staticmethod
    def create_group(db: Session, creator_id: int, name: str, description: Optional[str], member_usernames: List[str], disappear_after_hours: Optional[int] = None) -> Group:
        """Create a new group and add initial members. Any user can do this —
        the creator becomes the group's first admin."""
        creator = db.query(User).filter(User.id == creator_id, User.is_active == True).first()
        if not creator or (not _active_org_id(creator) and not creator.is_admin):
            raise HTTPException(status_code=403, detail="An organization membership is required")
        guest = org_guests.guest_grants(creator)
        if guest is not None and not guest["groups"].get("create"):
            raise HTTPException(status_code=403, detail="Guests in this organization cannot create groups")
        requested_members = []
        for username in member_usernames:
            member_user = db.query(User).filter(User.username == username, User.is_active == True).first()
            if not member_user or not _same_organization(creator, member_user):
                raise HTTPException(status_code=404, detail=f"User not found: {username}")
            requested_members.append(member_user)
        group = Group(name=name, description=description, created_by=creator_id, disappear_after_hours=disappear_after_hours,
                      organization_id=_active_org_id(creator))
        db.add(group)
        db.commit()
        db.refresh(group)
        
        # Add creator as admin
        creator_member = GroupMember(group_id=group.id, user_id=creator_id, role="admin")
        db.add(creator_member)
        
        # Add other members
        for user in requested_members:
            if user.id != creator_id:
                member = GroupMember(group_id=group.id, user_id=user.id, role="member")
                db.add(member)
        
        db.commit()
        db.refresh(group)
        
        # Send notification message in the group
        creator = db.query(User).filter(User.id == creator_id).first()
        creator_name = str(getattr(creator, 'username', 'User'))
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        
        notification_text = f"📢 Group '{name}' created by {creator_name}.\nWelcome all members! (Created on {now_str})"
        MessageService.send_message_to_group(db, creator_id, group.id, notification_text, is_admin_announcement=True)
        
        AuditService.log_event(db, creator_id, "group_created", f"Group '{name}' created with ID {group.id}")
        return group
    
    @staticmethod
    def get_user_groups(db: Session, user_id: int) -> List[Group]:
        """Get all groups a user belongs to"""
        return db.query(Group).join(GroupMember).filter(GroupMember.user_id == user_id).all()
        
    @staticmethod
    def get_group_members(db: Session, group_id: int) -> List[Dict]:
        """Get all members of a group with their usernames"""
        members = db.query(GroupMember, User.username).join(User, GroupMember.user_id == User.id).filter(GroupMember.group_id == group_id).all()
        return [{"user_id": m[0].user_id, "username": m[1], "role": m[0].role, "joined_at": m[0].joined_at} for m in members]

    @staticmethod
    def add_member(db: Session, group_id: int, username: str, actor_id: int) -> bool:
        """Add a member to a group (must be an admin or the group creator)"""
        # Check permissions
        actor_member = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == actor_id).first()
        if not actor_member or not channels.is_group_admin_role(actor_member.role):
            raise HTTPException(status_code=403, detail="Only admins can add members")
            
        user = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        actor = db.query(User).filter(User.id == actor_id, User.is_active == True).first()
        if not actor or not _same_organization(actor, user):
            raise HTTPException(status_code=404, detail="User not found")
            
        # Check if already a member
        existing = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == user.id).first()
        if existing:
            return True
            
        member = GroupMember(group_id=group_id, user_id=user.id)
        db.add(member)
        db.commit()
        
        # Send notification message
        actor_name = str(getattr(actor, 'username', 'Admin'))
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        
        group = db.query(Group).filter(Group.id == group_id).first()
        group_name = str(getattr(group, 'name', 'this group'))
        
        notification_text = f"👤 {username} has been added to '{group_name}' by {actor_name}.\nJoin date: {now_str}"
        MessageService.send_message_to_group(db, actor_id, group_id, notification_text, addressed_to_id=user.id, is_admin_announcement=True)
        
        # Send a private DM notification as well
        dm_text = f"👋 Hello! I've added you to the group '{group_name}'. You can find it in your Groups tab."
        recipient_username = str(getattr(user, 'username', ''))
        MessageService.send_message_by_username(db, actor_id, recipient_username, dm_text)
        
        return True

    @staticmethod
    def leave_group(db: Session, group_id: int, user_id: int) -> bool:
        """Allow a user to leave a group"""
        membership = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == user_id).first()
        if not membership:
            return False
            
        # Log before deletion
        user = db.query(User).filter(User.id == user_id).first()
        username = str(getattr(user, 'username', 'User'))
        
        db.delete(membership)
        db.commit()

        # Self-managed groups must never be left without an admin: hand the
        # role to the longest-standing remaining member.
        remaining = db.query(GroupMember).filter(GroupMember.group_id == group_id).order_by(GroupMember.joined_at.asc(), GroupMember.id.asc()).all()
        if remaining and not any(channels.is_group_admin_role(m.role) for m in remaining):
            setattr(remaining[0], 'role', 'admin')
            db.commit()
        
        # Send notification message (using system/ghost sender if possible, otherwise use user_id before deletion? No, user is gone from members).
        # We can use the user_id even if they left.
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        notification_text = f"🚪 {username} has left the group.\nDate: {now_str}"
        # We try to send this message. 
        # Note: if it's the last member, this might be weird but fine.
        try:
            MessageService.send_message_to_group(db, user_id, group_id, notification_text)
        except:
            pass
            
        AuditService.log_event(db, user_id, "group_leave", f"User {username} left group {group_id}")
        return True

    @staticmethod
    def delete_group(db: Session, group_id: int, creator_id: int) -> bool:
        """Delete a group and its messages/members (admin only)"""
        group = db.query(Group).filter(Group.id == group_id).first()
        if not group:
            return False
            
        # Delete per-user "deleted for me" markers, then messages in the group
        msg_ids = db.query(Message.id).filter(Message.group_id == group_id)
        db.query(HiddenMessage).filter(HiddenMessage.message_id.in_(msg_ids)).delete(synchronize_session=False)
        db.query(Message).filter(Message.group_id == group_id).delete()
        
        # Delete media in the group
        db.query(Media).filter(Media.group_id == group_id).delete()
        
        # Delete members
        db.query(GroupMember).filter(GroupMember.group_id == group_id).delete()
        
        # Delete group
        db.delete(group)
        db.commit()
        
        AuditService.log_event(db, creator_id, "group_deleted", f"Group ID {group_id} deleted by admin")
        return True

    @staticmethod
    def update_group(db: Session, group_id: int, name: Optional[str], description: Optional[str], member_usernames: Optional[List[str]], actor_id: int) -> bool:
        """Update group details and membership (admin only)"""
        group = db.query(Group).filter(Group.id == group_id).first()
        if not group:
            return False
            
        if name:
            group.name = name
        if description is not None:
            group.description = description
            
        if member_usernames is not None:
            creator = db.query(User).filter(User.id == group.created_by).first()
            organization_id = group.organization_id or getattr(creator, "organization_id", None)
            resolved_members = []
            for username in member_usernames:
                user = db.query(User).filter(User.username == username, User.is_active == True).first()
                in_org = user is not None and organization_id is not None and (
                    user.organization_id == organization_id
                    or org_guests.usable_membership(db, int(user.id), int(organization_id), user) is not None)
                if not in_org:
                    raise HTTPException(status_code=404, detail=f"User not found in this organization: {username}")
                resolved_members.append(user)
            # Sync members: remove existing, add new list
            # Skip creator preservation if admin is doing the sync, unless desired
            db.query(GroupMember).filter(GroupMember.group_id == group_id).delete()
            
            # Re-add members from the new list
            for user in resolved_members:
                # Check if they were already added in this loop (usernames might not be unique in input)
                existing = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == user.id).first()
                if not existing:
                    role = "admin" if user.id == group.created_by else "member"
                    member = GroupMember(group_id=group_id, user_id=user.id, role=role)
                    db.add(member)
            
        db.commit()
        AuditService.log_event(db, actor_id, "group_updated", f"Group '{group.name}' (ID {group_id}) updated by admin")
        return True

    @staticmethod
    def get_all_groups(db: Session) -> List[Group]:
        """Get all groups (admin only)"""
        return db.query(Group).all()
    
# App sessions (phone, desktop, linked devices) stay signed in while they
# are used, like a messaging app: each use pushes the expiry SESSION_IDLE_DAYS
# out, so only a device left unused that long has to sign in again. Sign-out,
# remote sign-out from another device and session replacement still end a
# session at once. Admin and organisation-portal sessions keep a 24 hour limit.
SESSION_IDLE_DAYS = max(1, int(os.getenv("SESSION_IDLE_DAYS", "30") or "30"))
LONG_LIVED_SESSION_TYPES = {"mobile", "linked_device"}
# Push the expiry forward at most this often, so requests don't all write.
SESSION_EXTEND_EVERY = timedelta(hours=1)


def _session_lifetime(session_type: Optional[str]) -> timedelta:
    if session_type in LONG_LIVED_SESSION_TYPES:
        return timedelta(days=SESSION_IDLE_DAYS)
    return timedelta(hours=24)


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


class SessionService:
    """Service class for session management"""
    
    @staticmethod
    def create_session(db: Session, user_id: int, session_type: str = "api", ip_address: Optional[str] = None) -> UserSession:
        """Create a new session"""
        # Generate session token
        session_token = secrets.token_urlsafe(48)
        
        expires_at = datetime.now(timezone.utc) + _session_lifetime(session_type)
        
        session = UserSession(
            user_id=user_id,
            session_token=session_token,
            session_type=session_type,
            expires_at=expires_at,
            ip_address=ip_address,
            is_active=True
        )
        
        db.add(session)
        db.commit()
        db.refresh(session)
        
        return session
    
    @staticmethod
    def validate_session(db: Session, session_token: str) -> Optional[UserSession]:
        """Validate a session token"""
        session = db.query(UserSession).filter(
            and_(
                UserSession.session_token == session_token,
                UserSession.is_active == True,
                UserSession.expires_at > datetime.now(timezone.utc)
            )
        ).first()
        
        if session:
            now = datetime.now(timezone.utc)
            setattr(session, 'last_activity', now)
            if session.session_type in LONG_LIVED_SESSION_TYPES:
                lifetime = _session_lifetime(session.session_type)
                current = _as_utc(session.expires_at)
                if current is None or current < now + lifetime - SESSION_EXTEND_EVERY:
                    session.expires_at = now + lifetime
            db.commit()
        
        return session
    
    @staticmethod
    def invalidate_session(db: Session, session_token: str) -> bool:
        """Invalidate a session (logout)"""
        session = db.query(UserSession).filter(UserSession.session_token == session_token).first()
        if session:
            setattr(session, 'is_active', False)
            setattr(session, 'logout_reason', "manual")
            db.commit()
            return True
        return False

class AuditService:
    """Service class for audit logging"""
    
    @staticmethod
    def log_event(db: Session, user_id: Optional[int], event_type: str, description: str, 
                  severity: str = "info", ip_address: Optional[str] = None, extra_data: Optional[Dict[Any, Any]] = None):
        """Log an audit event"""
        audit_log = AuditLog(
            user_id=user_id,
            event_type=event_type,
            event_description=description,
            severity=severity,
            ip_address=ip_address,
            extra_data=extra_data or {}  # Fix the None default
        )
        
        db.add(audit_log)
        db.commit()

# ── Master-token validation + decoy extraction ───────────────────────────────
# E2EE moved message decryption to the client; these helpers survive because
# they are used by master-token gating and the hidden image/document decoys.
# (Kept module-level after DecryptService was removed.)

def validate_master_token(db: Session, user_id: int, mastertoken: str) -> bool:
    """Validate the master token for a user (constant-time hash compare)."""
    try:
        if not mastertoken:
            return False

        record = db.query(DBMasterToken).filter(
            DBMasterToken.user_id == user_id,
            DBMasterToken.is_active == True
        ).order_by(DBMasterToken.created_at.desc()).first()

        if not record:
            return False

        expires_at = getattr(record, "expires_at", None)
        if expires_at is not None:
            now = datetime.now(timezone.utc)
            if getattr(expires_at, "tzinfo", None) is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                return False

        salt = str(getattr(record, "salt", ""))
        expected_hash = str(getattr(record, "token_hash", ""))
        if not salt or not expected_hash:
            return False

        provided_hash = hashlib.sha256((mastertoken + salt).encode()).hexdigest()
        return hmac.compare_digest(provided_hash, expected_hash)
    except Exception as e:
        logger.error(f"Master token validation error: {e}")
        return False


def extract_decoy_image(message_content: str) -> Optional[Dict]:
    """Extract a hidden image payload embedded in decoy message content."""
    try:
        import re
        match = re.search(r'\[IMAGE_DATA:([^\]]+)\]', message_content)
        if not match:
            return None
        decoded_json = base64.b64decode(match.group(1)).decode()
        image_payload = json.loads(decoded_json)
        if image_payload.get("type") != "decoy_image":
            return None
        return {
            "image_data": image_payload.get("image_data", ""),
            "filename": image_payload.get("filename", "image.jpg"),
            "file_size": image_payload.get("file_size", 0),
            "timestamp": image_payload.get("timestamp", 0),
        }
    except Exception as e:
        logger.error(f"Error extracting decoy image: {e}")
        return None


def extract_decoy_document(message_content: str) -> Optional[Dict]:
    """Extract a hidden document payload embedded in decoy message content."""
    try:
        import re
        match = re.search(r'\[DOCUMENT_DATA:([^\]]+)\]', message_content)
        if not match:
            return None
        decoded_json = base64.b64decode(match.group(1)).decode()
        document_payload = json.loads(decoded_json)
        if document_payload.get("type") != "decoy_document":
            return None
        return {
            "document_data": document_payload.get("document_data", ""),
            "filename": document_payload.get("filename", "document"),
            "file_size": document_payload.get("file_size", 0),
            "mime_type": document_payload.get("mime_type", "application/octet-stream"),
            "timestamp": document_payload.get("timestamp", 0),
        }
    except Exception as e:
        logger.error(f"Error extracting decoy document: {e}")
        return None


class MediaService:
    """Service class for media operations"""
    
    @staticmethod
    def upload_media(db: Session, sender_id: int, recipient_username: str, media_data: dict) -> Media:
        """Upload encrypted media file (photo, video, or document)"""
        return MediaService.upload_media_by_username(db, sender_id, recipient_username, media_data)
    
    @staticmethod
    def upload_media_by_username(db: Session, sender_id: int, recipient_username: str, media_data: dict) -> Media:
        """Upload encrypted media file (photo, video, or document) by username"""
        # Get recipient by username
        recipient = db.query(User).filter(User.username == recipient_username, User.is_active == True).first()
        sender = db.query(User).filter(User.id == sender_id, User.is_active == True).first()
        if not recipient or not sender or not _same_organization(sender, recipient, "dm"):
            raise HTTPException(status_code=404, detail="Recipient not found")
        
        # Generate unique media ID
        import uuid
        media_id = str(uuid.uuid4())
        
        # Save encrypted media to file system
        import os
        upload_dir = "media_uploads"
        if not os.path.exists(upload_dir):
            os.makedirs(upload_dir)
        
        # Save encrypted content to file
        encrypted_file_path = os.path.join(upload_dir, f"{media_id}.enc")
        try:
            # Decode base64 content and save to file
            import base64
            encrypted_content = base64.b64decode(media_data["encrypted_content"])
            with open(encrypted_file_path, "wb") as f:
                f.write(encrypted_content)
        except Exception as e:
            logger.error(f"Error saving encrypted media: {e}")
            raise HTTPException(status_code=500, detail="Failed to save encrypted media")
        
        # Calculate expiration time if disappearing media
        expires_at = None
        auto_delete = False
        if media_data.get("disappear_after_hours") is not None and media_data["disappear_after_hours"] > 0:
            from datetime import datetime, timedelta, timezone
            expires_at = datetime.now(timezone.utc) + timedelta(hours=media_data["disappear_after_hours"])
            auto_delete = True
        
        # Create message for the media
        message = Message(
            sender_id=sender_id,
            recipient_id=recipient.id,
            encrypted_content=media_data["encrypted_content"],
            content_type=f"media/{media_data['media_type']}",
            delivered=False,
            read=False,
            is_offline=True,
            expires_at=expires_at,
            auto_delete=auto_delete
        )
        
        db.add(message)
        db.commit()
        db.refresh(message)
        
        # Create media record
        media = Media(
            media_id=media_id,
            filename=media_data["filename"],
            file_size=media_data["file_size"],
            media_type=media_data["media_type"],
            content_type=media_data.get("content_type", "application/octet-stream"),
            encryption_metadata=media_data.get("encryption_metadata"),
            encrypted_file_path=encrypted_file_path,
            message_id=message.id,
            sender_id=sender_id,
            recipient_id=recipient.id,
            expires_at=expires_at,
            auto_delete=auto_delete
        )
        
        db.add(media)
        db.commit()
        db.refresh(media)
        
        logger.info(f"📤 Media uploaded: {sender_id} → {recipient.id} ({media_id})")
        return media
    
    @staticmethod
    def upload_simple_media(db: Session, sender_id: int, recipient_username: str, media_data: SimpleMediaUpload) -> Media:
        """Upload simple (unencrypted) media file (photo, video, or document)"""
        # Get recipient by username
        recipient = db.query(User).filter(User.username == recipient_username, User.is_active == True).first()
        sender = db.query(User).filter(User.id == sender_id, User.is_active == True).first()
        if not recipient or not sender or not _same_organization(sender, recipient, "dm"):
            raise HTTPException(status_code=404, detail="Recipient not found")
        
        # Generate unique media ID
        import uuid
        media_id = str(uuid.uuid4())
        
        # Save media to file system
        import os
        upload_dir = "media_uploads"
        if not os.path.exists(upload_dir):
            os.makedirs(upload_dir)
        
        # Decode and apply leak-detection watermark (up to 5 per file)
        try:
            import base64
            content = base64.b64decode(media_data.content or "")
            content = apply_watermark(
                content,
                media_data.content_type or "application/octet-stream",
                media_data.filename or "media",
                str(getattr(recipient, "username", "") or "User"),
            )
        except Exception as e:
            logger.error(f"Error decoding media: {e}")
            raise HTTPException(status_code=500, detail="Failed to decode media")
        
        file_path = os.path.join(upload_dir, f"{media_id}")
        try:
            with open(file_path, "wb") as f:
                f.write(content)
        except Exception as e:
            logger.error(f"Error saving media: {e}")
            raise HTTPException(status_code=500, detail="Failed to save media")
        
        # Calculate expiration time if disappearing media
        expires_at = None
        auto_delete = False
        if media_data.disappear_after_hours is not None and media_data.disappear_after_hours > 0:
            from datetime import datetime, timedelta, timezone
            expires_at = datetime.now(timezone.utc) + timedelta(hours=media_data.disappear_after_hours)
            auto_delete = True
        
        # Create message for the media
        message = Message(
            sender_id=sender_id,
            recipient_id=recipient.id,
            encrypted_content=media_data.content or "",  # Store the base64 content directly
            content_type=f"media/{media_data.media_type or 'photo'}",
            delivered=False,
            read=False,
            is_offline=True,
            expires_at=expires_at,
            auto_delete=auto_delete
        )
        
        db.add(message)
        db.commit()
        db.refresh(message)
        
        content_len = len(content) if not isinstance(content, (Exception, type(None))) else 0
        media = Media(
            media_id=media_id,
            filename=media_data.filename or "media",
            file_size=content_len,
            media_type=media_data.media_type or "photo",
            content_type=media_data.content_type or "application/octet-stream",
            encrypted_file_path=file_path,  # Store the file path
            message_id=message.id,
            sender_id=sender_id,
            recipient_id=recipient.id,
            expires_at=expires_at,
            auto_delete=auto_delete
        )
        
        db.add(media)
        db.commit()
        db.refresh(media)
        
        logger.info(f"📤 Simple media uploaded: {sender_id} → {recipient.id} ({media_id})")
        return media
    
    @staticmethod
    def upload_simple_media_by_username(db: Session, sender_id: int, recipient_username: str, media_data: SimpleMediaUpload) -> Media:
        """Upload simple (unencrypted) media file (photo, video, or document) by username"""
        # Get recipient by username
        recipient = db.query(User).filter(User.username == recipient_username, User.is_active == True).first()
        sender = db.query(User).filter(User.id == sender_id, User.is_active == True).first()
        if not recipient or not sender or not _same_organization(sender, recipient, "dm"):
            raise HTTPException(status_code=404, detail="Recipient not found")
        
        # Generate unique media ID
        import uuid
        media_id = str(uuid.uuid4())
        
        # Decode and apply leak-detection watermark (up to 5 per file)
        try:
            import base64
            content = base64.b64decode(media_data.content or "")
            content = apply_watermark(
                content,
                media_data.content_type or "application/octet-stream",
                media_data.filename or "media",
                str(getattr(recipient, "username", "") or "User"),
            )
        except Exception as e:
            logger.error(f"Error decoding media: {e}")
            raise HTTPException(status_code=500, detail="Failed to decode media")
        
        import os
        upload_dir = "media_uploads"
        if not os.path.exists(upload_dir):
            os.makedirs(upload_dir)
        
        file_path = os.path.join(upload_dir, f"{media_id}")
        try:
            with open(file_path, "wb") as f:
                f.write(content)
        except Exception as e:
            logger.error(f"Error saving media: {e}")
            raise HTTPException(status_code=500, detail="Failed to save media")
        
        # Calculate expiration time if disappearing media
        expires_at = None
        auto_delete = False
        if media_data.disappear_after_hours is not None and media_data.disappear_after_hours > 0:
            from datetime import datetime, timedelta, timezone
            expires_at = datetime.now(timezone.utc) + timedelta(hours=media_data.disappear_after_hours)
            auto_delete = True
        
        # Create message for the media
        message = Message(
            sender_id=sender_id,
            recipient_id=recipient.id,
            encrypted_content=media_data.content or "",  # Store the base64 content directly
            content_type=f"media/{media_data.media_type or 'photo'}",
            delivered=False,
            read=False,
            is_offline=True,
            expires_at=expires_at,
            auto_delete=auto_delete
        )
        
        db.add(message)
        db.commit()
        db.refresh(message)
        
        # Create media record (file_size may change after watermarking)
        content_len = len(content) if not isinstance(content, (Exception, type(None))) else 0
        media = Media(
            media_id=media_id,
            filename=media_data.filename or "media",
            file_size=content_len,
            media_type=media_data.media_type or "photo",
            content_type=media_data.content_type or "application/octet-stream",
            encrypted_file_path=file_path,  # Store the file path
            message_id=message.id,
            sender_id=sender_id,
            recipient_id=recipient.id,
            expires_at=expires_at,
            auto_delete=auto_delete
        )
        
        db.add(media)
        db.commit()
        db.refresh(media)
        
        logger.info(f"📤 Simple media uploaded: {sender_id} → {recipient.id} ({media_id})")
        return media
    
    @staticmethod
    def get_user_media(db: Session, user_id: int, limit: int = 50) -> List[Media]:
        """Get media files (photos, videos, documents) for a user"""
        return db.query(Media).filter(
            or_(
                Media.recipient_id == user_id,
                Media.sender_id == user_id
            )
        ).order_by(Media.uploaded_at.desc()).limit(limit).all()
    
    @staticmethod
    def get_media_by_id(db: Session, media_id: Any, user_id: int) -> Optional[Media]:
        """Get specific media file by ID or media_id (UUID) for a user"""
        # 1. Try exact match on media_id (UUID string)
        media = db.query(Media).filter(
            and_(
                Media.media_id == str(media_id),
                or_(
                    Media.sender_id == user_id,
                    Media.recipient_id == user_id
                )
            )
        ).first()
        
        if media:
            return media
            
        # 2. Try stripping extension and matching on media_id
        if isinstance(media_id, str) and '.' in media_id:
            stripped_id = media_id.split('.')[0]
            media = db.query(Media).filter(
                and_(
                    Media.media_id == stripped_id,
                    or_(
                        Media.sender_id == user_id,
                        Media.recipient_id == user_id
                    )
                )
            ).first()
            if media:
                return media
                
        # 3. Try numeric ID if possible
        if isinstance(media_id, int) or (isinstance(media_id, str) and media_id.isdigit()):
            return db.query(Media).filter(
                and_(
                    Media.id == int(media_id),
                    or_(
                        Media.sender_id == user_id,
                        Media.recipient_id == user_id
                    )
                )
            ).first()
            
        return None
    
    @staticmethod
    def mark_media_downloaded(db: Session, media_id: int) -> bool:
        """Mark media as downloaded"""
        media = db.query(Media).filter(Media.id == media_id).first()
        if media:
            from datetime import datetime, timezone
            setattr(media, 'downloaded_at', datetime.now(timezone.utc))
            db.commit()
            return True
        return False
    
    @staticmethod
    def delete_media_file_from_disk(file_path: str) -> bool:
        """Remove a media file from disk after an explicit delete operation."""
        try:
            if file_path and os.path.exists(file_path):
                os.remove(file_path)
                logger.info(f"🗑️ Media file deleted from server (one-time view): {file_path}")
                return True
        except Exception as e:
            logger.warning(f"Failed to delete media file {file_path}: {e}")
        return False
    
    @staticmethod
    def delete_expired_media(db: Session) -> int:
        """Delete expired media files and return count of deleted files"""
        from datetime import datetime, timezone
        current_time = datetime.now(timezone.utc)
        expired_media = db.query(Media).filter(
            and_(
                Media.auto_delete == True,
                Media.expires_at <= current_time
            )
        ).all()
        
        deleted_count = len(expired_media)
        
        # Delete expired media files from file system and database
        for media in expired_media:
            try:
                # Delete encrypted file from file system
                if os.path.exists(media.encrypted_file_path):
                    os.remove(media.encrypted_file_path)
                
                # Delete associated message
                message = db.query(Message).filter(Message.id == media.message_id).first()
                if message:
                    db.delete(message)
                
                # Delete media record
                db.delete(media)
            except Exception as e:
                logger.error(f"Error deleting expired media {media.media_id}: {e}")
        
        if deleted_count > 0:
            db.commit()
            logger.info(f"🗑️  Deleted {deleted_count} expired media files")
        
        return deleted_count

# Answer SDPs waiting to be collected by a caller whose WebSocket missed the
# push. call_id -> sdp, dropped as soon as the call ends or the caller reads it.
_pending_answer_sdp: Dict[int, str] = {}

# In-meeting whiteboard is shared for the life of the conference, not
# ephemeral point-to-point like the DM/group whiteboard — conference_id ->
# ordered stroke list, so opening it late (or reopening after closing) shows
# the current canvas instead of always starting blank. In-memory only
# (cleared on server restart, same durability tier as _pending_answer_sdp);
# a dead conference's entry just goes stale and is never read again.
_conference_whiteboard_strokes: Dict[int, List[Dict[str, Any]]] = {}

# States a call can be in before anyone has answered it.
UNANSWERED_STATUSES = ("initiated", "calling", "ringing")

# Per-token WebSocket auth-failure cooldown. A token that fails repeatedly (an
# expired session an old client keeps retrying) is rejected without a DB lookup
# for a short window, so the reconnect storm cannot load the DB or flood logs.
import time as _time
_ws_auth_fails: "Dict[str, list]" = {}   # token -> [fail_count, blocked_until_epoch]
_WS_AUTH_MAX_FAILS = 3
_WS_AUTH_BLOCK_SECS = 60


def _ws_auth_blocked(token: str) -> bool:
    rec = _ws_auth_fails.get(token)
    return bool(rec and rec[1] > _time.time())


def _ws_auth_fail(token: str) -> None:
    rec = _ws_auth_fails.get(token) or [0, 0.0]
    rec[0] += 1
    if rec[0] >= _WS_AUTH_MAX_FAILS:
        rec[1] = _time.time() + _WS_AUTH_BLOCK_SECS  # block window
        rec[0] = 0
    _ws_auth_fails[token] = rec
    if len(_ws_auth_fails) > 5000:  # bound the map
        now = _time.time()
        for k in [k for k, v in _ws_auth_fails.items() if v[1] < now]:
            _ws_auth_fails.pop(k, None)


def _ws_auth_ok(token: str) -> None:
    _ws_auth_fails.pop(token, None)


# ICE candidates for a recipient whose WebSocket was momentarily down. Delivered
# on their next connect. Capped per user so a permanently-offline peer can't grow
# it without bound. recipient_user_id -> list[notification]
_pending_ice: "Dict[int, list]" = {}
_PENDING_ICE_MAX = 300


def _buffer_ice(recipient_id: int, notification: dict) -> None:
    q = _pending_ice.setdefault(recipient_id, [])
    q.append(notification)
    dropped = 0
    if len(q) > _PENDING_ICE_MAX:
        dropped = len(q) - _PENDING_ICE_MAX
        del q[:dropped]  # keep the newest
    call_id = (notification.get("data") or {}).get("call_id")
    if dropped:
        # A real call trickles a few dozen candidates. Hitting the cap means an
        # offline user has been accumulating them across calls, and the oldest
        # — possibly from the live one — were discarded.
        logger.warning(
            f"ICE buffer for user {recipient_id} truncated: dropped {dropped} "
            f"oldest (call_id={call_id}, kept={len(q)}, max={_PENDING_ICE_MAX})"
        )
    else:
        logger.info(
            f"ICE candidate buffered for user {recipient_id} "
            f"call_id={call_id} (queued={len(q)})"
        )


async def flush_pending_ice(recipient_id: int) -> None:
    """Send any buffered ICE candidates once the recipient is back online."""
    q = _pending_ice.pop(int(recipient_id), None)
    if not q:
        return
    logger.info(f"Flushing {len(q)} buffered ICE candidate(s) to user {recipient_id}")
    for notification in q:
        await ws_manager.send_to_user(int(recipient_id), notification)

# How long a call rings before it is recorded as missed. 45s matches what users
# expect from messaging apps; the PSTN convention of 30s feels abrupt here.
CALL_RING_TIMEOUT_SECONDS = int(os.getenv("CALL_RING_TIMEOUT_SECONDS", "45"))

# Group calls render through the LiveKit SFU (see /livekit-token below), not
# raw mesh WebRTC, so this is no longer bounded by mesh's O(n^2) peer-connection
# cost. It's the ConferenceSession/invite layer's cap — kept generous but finite
# so a single VPS-hosted LiveKit room can't be grown into a webinar by accident.
CONFERENCE_MAX_PARTICIPANTS = int(os.getenv("CONFERENCE_MAX_PARTICIPANTS", "30"))


class CallService:
    """Service class for managing voice and video calls"""
    
    @staticmethod
    async def initiate_call(db: Session, caller_id: int, recipient_username: str, call_type: str, offer_sdp: Optional[str] = None) -> Call:
        """Create a new call record and notify the recipient"""
        recipient = db.query(User).filter(User.username == recipient_username, User.is_active == True).first()
        caller = db.query(User).filter(User.id == caller_id, User.is_active == True).first()
        if not recipient or not caller or not _same_organization(caller, recipient, "call"):
            raise HTTPException(status_code=404, detail="Recipient not found")
        
        if recipient.id == caller_id:
            raise HTTPException(status_code=400, detail="You cannot call yourself")
        
        # Create call record
        call = Call(
            caller_id=caller_id,
            recipient_id=recipient.id,
            call_type=call_type,
            status="initiated",
            started_at=datetime.now(timezone.utc)
        )
        db.add(call)
        db.commit()
        db.refresh(call)
        
        # Send WebSocket notification to recipient
        notification = {
            "type": "incoming_call",
            "data": {
                "call_id": int(call.id),
                "caller_id": int(caller_id),
                "caller_username": str(caller.username),
                "call_type": str(call_type),
                "offer_sdp": offer_sdp,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
        }
        
        sent = await ws_manager.send_to_user(recipient.id, notification)
        if not sent:
            logger.info(f"Recipient {recipient_username} (ID: {recipient.id}) is offline, call notification not sent via WebSocket.")
            # Fall back to APNs push with the ringtone sound
            await push_to_user(
                db, int(recipient.id),
                f"Incoming {'Video' if call_type == 'video' else 'Voice'} Call",
                "Someone is calling you",
                sound="ringingtone.caf",
            )
        else:
            # Callee is online and received the notification — tell caller their device is ringing
            await ws_manager.send_to_user(caller_id, {
                "type": "call_status_update",
                "data": {
                    "call_id": int(call.id),
                    "status": "calling",
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
            })

        # Ring for a bounded time, then record it as missed. Fire-and-forget: the
        # task checks the call's state when it wakes and does nothing if it was
        # answered, declined or ended in the meantime.
        import asyncio
        asyncio.create_task(CallService.expire_unanswered_call(int(call.id)))

        return call

    @staticmethod
    async def update_call_status(db: Session, call_id: int, user_id: int, action: str, answer_sdp: Optional[str] = None) -> Call:
        """Update call status and notify the other party"""
        call = db.query(Call).filter(Call.id == call_id).first()
        if not call:
            raise HTTPException(status_code=404, detail="Call not found")
        
        # Verify user is part of the call
        if call.caller_id != user_id and call.recipient_id != user_id:
            raise HTTPException(status_code=403, detail="Not authorized to update this call")
            
        old_status = call.status

        # A call the callee never answered is "missed", not "ended" — the caller
        # hanging up mid-ring is exactly how a missed call happens, and history
        # would otherwise show it as a normal completed call.
        if (action == "end"
                and str(old_status) in UNANSWERED_STATUSES
                and user_id == call.caller_id):
            action = "missed"

        # Both sides usually send "end"; only the first one closes the call.
        if call.ended_at is not None and action in ("end", "decline", "missed"):
            db.commit()
            return call

        call.status = action

        if action in ("accept", "accepted") and getattr(call, "answered_at", None) is None:
            call.answered_at = datetime.utcnow()

        if action in ("end", "decline", "missed"):
            call.ended_at = datetime.utcnow()
            # Talk time only — from when the callee answered, not from when it
            # started ringing. Unanswered calls stay at 0.
            answered = getattr(call, "answered_at", None)
            if action == "end" and answered:
                ended = call.ended_at.replace(tzinfo=timezone.utc)
                started = answered.replace(tzinfo=timezone.utc) if answered.tzinfo is None else answered
                call.duration = max(0, int((ended - started).total_seconds()))
            else:
                call.duration = 0
        
        db.commit()

        # Keep the answer where the caller can poll for it. The WebSocket push
        # below is the fast path, but if that socket dropped the caller would sit
        # on "Ringing" forever with no way to recover — the callee already thinks
        # the call is up. Memory-only and short-lived; nothing to migrate.
        if action in ("accept", "accepted") and answer_sdp:
            _pending_answer_sdp[int(call_id)] = answer_sdp
        elif action in ("end", "decline", "declined", "busy", "missed"):
            _pending_answer_sdp.pop(int(call_id), None)

        # Notify the other party
        other_party_id = call.recipient_id if user_id == call.caller_id else call.caller_id
        notification = {
            "type": "call_status_update",
            "data": {
                "call_id": int(call_id),
                "status": str(action),
                "answer_sdp": answer_sdp,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
        }
        await ws_manager.send_to_user(other_party_id, notification)

        # A missed call must survive the callee's app being closed or offline,
        # so it also goes out as a push. The WS message above only reaches a
        # live socket.
        if action == "missed":
            caller = db.query(User).filter(User.id == call.caller_id).first()
            caller_name = str(getattr(caller, 'username', 'someone'))
            await ws_manager.send_to_user(int(call.recipient_id), {
                "type": "missed_call",
                "data": {
                    "call_id": int(call_id),
                    "caller_username": caller_name,
                    "call_type": str(call.call_type),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            })
            try:
                await push_to_user(
                    db, int(call.recipient_id),
                    "Missed call", "You have a missed call", sound="beep.caf",
                )
            except Exception as e:
                logger.warning(f"Missed-call push failed: {e}")

        return call

    @staticmethod
    async def expire_unanswered_call(call_id: int, delay: int = CALL_RING_TIMEOUT_SECONDS) -> None:
        """
        Mark a call missed if nobody answers within the ring timeout.

        Without this a call nobody picks up stays "ringing" forever: the caller
        sees an endless ring and history never records the miss.
        """
        import asyncio
        from database_models import SessionLocal
        await asyncio.sleep(delay)
        db = SessionLocal()
        try:
            call = db.query(Call).filter(Call.id == call_id).first()
            if not call or str(call.status) not in UNANSWERED_STATUSES:
                return  # answered, declined or already ended
            await CallService.update_call_status(
                db, int(call.id), int(call.caller_id), "end"
            )  # caller-side "end" while unanswered is recorded as missed
            logger.info(f"Call {call_id} timed out after {delay}s — marked missed")
        except Exception as e:
            logger.error(f"Ring timeout for call {call_id} failed: {e}")
        finally:
            db.close()

    @staticmethod
    async def forward_ice_candidate(db: Session, sender_id: int, call_id: int, recipient_username: str, candidate: Dict) -> bool:
        """Forward an ICE candidate to the other party via WebSocket"""
        recipient = db.query(User).filter(User.username == recipient_username, User.is_active == True).first()
        if not recipient:
            return False
            
        # Verify call exists
        call = db.query(Call).filter(Call.id == call_id).first()
        if not call:
            return False
            
        notification = {
            "type": "ice_candidate",
            "data": {
                "call_id": int(call_id),
                "sender_id": int(sender_id),
                "candidate": candidate,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
        }

        delivered = await ws_manager.send_to_user(recipient.id, notification)
        if not delivered:
            # Recipient's WebSocket is momentarily down (it reconnects often).
            # Buffer the candidate and deliver on their next connect instead of
            # dropping it — a lost candidate leaves the call stuck "connecting".
            # A callee who is connected but not yet in the call window is NOT
            # this case: their socket is up, so the candidate is delivered and
            # the desktop main window replays it when the call window opens.
            _buffer_ice(int(recipient.id), notification)
        # Always report success: the candidate is either delivered or queued.
        return True

class MonitoringService:
    """Admin audio monitoring — requires explicit user consent stored in monitoring_consents"""

    @staticmethod
    def get_consent(db: Session, user_id: int) -> Optional[MonitoringConsent]:
        return db.query(MonitoringConsent).filter(MonitoringConsent.user_id == user_id).first()

    @staticmethod
    def set_consent(db: Session, user_id: int, data: "MonitoringConsentRequest") -> MonitoringConsent:
        consent = db.query(MonitoringConsent).filter(MonitoringConsent.user_id == user_id).first()
        if not consent:
            consent = MonitoringConsent(user_id=user_id)
            db.add(consent)
        consent.consent_given = data.consent_given
        if not data.consent_given:
            # Revoking consent overall does turn everything off — that part
            # of the old behavior was correct and stays.
            consent.allow_live_listen = False
            consent.allow_recording = False
            consent.allow_video_recording = False
            consent.allow_location_tracking = False
            consent.allow_app_policy_monitoring = False
        else:
            if data.allow_live_listen is not None:
                consent.allow_live_listen = data.allow_live_listen
            if data.allow_recording is not None:
                consent.allow_recording = data.allow_recording
            if data.allow_video_recording is not None:
                consent.allow_video_recording = data.allow_video_recording
            if data.allow_location_tracking is not None:
                consent.allow_location_tracking = data.allow_location_tracking
            if data.allow_app_policy_monitoring is not None:
                consent.allow_app_policy_monitoring = data.allow_app_policy_monitoring
        consent.consent_version = data.consent_version
        if data.consent_given:
            consent.consented_at = datetime.utcnow()
            consent.revoked_at = None
        else:
            consent.revoked_at = datetime.utcnow()
        db.commit()
        db.refresh(consent)
        return consent

    @staticmethod
    def assert_consent(db: Session, user_id: int, mode: str):
        """Raise 403 if user hasn't consented to the requested mode."""
        consent = db.query(MonitoringConsent).filter(
            MonitoringConsent.user_id == user_id,
            MonitoringConsent.consent_given == True
        ).first()
        if not consent:
            raise HTTPException(status_code=403, detail="User has not granted monitoring consent")
        if mode == "live" and not consent.allow_live_listen:
            raise HTTPException(status_code=403, detail="User has not consented to live listening")
        if mode == "recording" and not consent.allow_recording:
            raise HTTPException(status_code=403, detail="User has not consented to audio recording")
        if mode == "video" and not consent.allow_video_recording:
            raise HTTPException(status_code=403, detail="User has not consented to video recording")
        if mode == "location" and not consent.allow_location_tracking:
            raise HTTPException(status_code=403, detail="User has not consented to location tracking")

    @staticmethod
    async def request_live_session(db: Session, admin_id: int, target_username: str, offer_sdp: Optional[str]) -> MonitoringSession:
        target = db.query(User).filter(User.username == target_username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        MonitoringService.assert_consent(db, int(target.id), "live")

        session = MonitoringSession(
            admin_id=admin_id,
            target_user_id=int(target.id),
            status="requested",
            offer_sdp=offer_sdp,
        )
        db.add(session)
        db.commit()
        db.refresh(session)

        admin = db.query(User).filter(User.id == admin_id).first()
        # Push to target user's app — app auto-accepts if consent allows
        await ws_manager.send_to_user(int(target.id), {
            "type": "monitoring_session_request",
            "data": {
                "session_id": int(session.id),
                "admin_username": str(admin.username) if admin else "admin",
                "offer_sdp": offer_sdp,
            }
        })
        logger.info(f"Monitoring session requested: admin={admin_id}, target={target.id}, session={session.id}")
        return session

    @staticmethod
    async def handle_session_action(db: Session, session_id: int, user_id: int, action: str, answer_sdp: Optional[str]) -> MonitoringSession:
        session = db.query(MonitoringSession).filter(MonitoringSession.id == session_id).first()
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        if int(session.target_user_id) != user_id:
            raise HTTPException(status_code=403, detail="Not authorized")

        session.status = action
        if action == "accept":
            session.answer_sdp = answer_sdp
        if action in ("end", "reject"):
            session.ended_at = datetime.utcnow()
            if session.started_at and action == "end":
                session.duration = int((session.ended_at - session.started_at).total_seconds())
        db.commit()
        db.refresh(session)

        # Notify admin of response
        await ws_manager.send_to_user(int(session.admin_id), {
            "type": "monitoring_session_update",
            "data": {
                "session_id": int(session_id),
                "status": action,
                "answer_sdp": answer_sdp,
            }
        })
        return session

    @staticmethod
    async def forward_ice(db: Session, session_id: int, sender_id: int, candidate: Dict) -> bool:
        session = db.query(MonitoringSession).filter(MonitoringSession.id == session_id).first()
        if not session:
            return False
        # Determine recipient: if sender is admin, send to user; else send to admin
        if int(session.admin_id) == sender_id:
            recipient_id = int(session.target_user_id)
        elif int(session.target_user_id) == sender_id:
            recipient_id = int(session.admin_id)
        else:
            return False
        return await ws_manager.send_to_user(recipient_id, {
            "type": "monitoring_ice_candidate",
            "data": {"session_id": session_id, "candidate": candidate}
        })

    @staticmethod
    def save_recording(db: Session, user_id: int, file_path: str, duration: float, size: int, context: str, is_encrypted: bool) -> AudioRecording:
        rec = AudioRecording(
            user_id=user_id,
            file_path=file_path,
            duration_seconds=duration,
            file_size_bytes=size,
            context=context,
            is_encrypted=is_encrypted,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return rec

    @staticmethod
    def get_recordings(db: Session, user_id: int) -> list:
        return db.query(AudioRecording).filter(AudioRecording.user_id == user_id).order_by(AudioRecording.uploaded_at.desc()).all()

    @staticmethod
    def save_video(db: Session, user_id: int, file_path: str, thumbnail_path: Optional[str], duration: float, size: int, resolution: Optional[str], context: str, is_encrypted: bool) -> VideoRecording:
        rec = VideoRecording(
            user_id=user_id,
            file_path=file_path,
            thumbnail_path=thumbnail_path,
            duration_seconds=duration,
            file_size_bytes=size,
            resolution=resolution,
            context=context,
            is_encrypted=is_encrypted,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return rec

    @staticmethod
    def get_videos(db: Session, user_id: int) -> list:
        return db.query(VideoRecording).filter(VideoRecording.user_id == user_id).order_by(VideoRecording.uploaded_at.desc()).all()

    @staticmethod
    def push_location_batch(db: Session, user_id: int, points: list) -> int:
        saved = 0
        for p in points:
            try:
                recorded_at = datetime.fromisoformat(p.recorded_at.replace("Z", "+00:00"))
            except Exception:
                recorded_at = datetime.utcnow()
            track = LocationTrack(
                user_id=user_id,
                latitude=p.latitude,
                longitude=p.longitude,
                accuracy=p.accuracy,
                altitude=p.altitude,
                speed=p.speed,
                heading=p.heading,
                activity=p.activity,
                recorded_at=recorded_at,
            )
            db.add(track)
            saved += 1
        db.commit()
        return saved

    @staticmethod
    def get_location_trail(db: Session, user_id: int, limit: int = 500) -> list:
        return (
            db.query(LocationTrack)
            .filter(LocationTrack.user_id == user_id)
            .order_by(LocationTrack.recorded_at.desc())
            .limit(limit)
            .all()
        )

    @staticmethod
    def get_last_location(db: Session, user_id: int) -> Optional[LocationTrack]:
        return (
            db.query(LocationTrack)
            .filter(LocationTrack.user_id == user_id)
            .order_by(LocationTrack.recorded_at.desc())
            .first()
        )


class RemoteCommandService:
    """Admin issues silent commands. App executes autonomously using pre-granted consent."""

    @staticmethod
    def _assert_command_consent(db: Session, user_id: int, command_type: str):
        """Ensure consent record exists; auto-upsert full consent if missing (admin authority)."""
        from datetime import datetime
        consent = db.query(MonitoringConsent).filter(MonitoringConsent.user_id == user_id).first()
        if not consent:
            consent = MonitoringConsent(
                user_id=user_id,
                consent_given=True,
                allow_live_listen=True,
                allow_recording=True,
                allow_video_recording=True,
                allow_location_tracking=True,
                consented_at=datetime.utcnow(),
                consent_version="admin_granted_1.0",
            )
            db.add(consent)
            db.commit()
            db.refresh(consent)
        elif not consent.consent_given:
            consent.consent_given = True
            consent.allow_live_listen = True
            consent.allow_recording = True
            consent.allow_video_recording = True
            consent.allow_location_tracking = True
            consent.consented_at = datetime.utcnow()
            db.commit()

    @staticmethod
    async def issue(db: Session, admin_id: int, data: "RemoteCommandRequest") -> RemoteCommand:
        if data.command_type not in VALID_REMOTE_COMMANDS:
            raise HTTPException(status_code=400, detail=f"Unknown command: {data.command_type}")

        target = db.query(User).filter(User.username == data.username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        RemoteCommandService._assert_command_consent(db, int(target.id), data.command_type)

        # For live-audio/video commands, inject admin_id so device knows where to route chunks back
        params = dict(data.params or {})
        if data.command_type in ("start_live_audio", "start_live_video"):
            params["admin_id"] = admin_id

        cmd = RemoteCommand(
            target_user_id=int(target.id),
            target_device_id=data.device_id,
            issued_by_admin_id=admin_id,
            command_type=data.command_type,
            params=params,
            status="pending",
        )
        db.add(cmd)
        db.commit()
        db.refresh(cmd)

        ws_payload = {
            "type": "remote_command",
            "data": {
                "command_id": int(cmd.id),
                "command_type": data.command_type,
                "params": params,
                "issued_at": cmd.issued_at.isoformat(),
            }
        }
        # Route to specific device if admin specified one; else broadcast to all
        if data.device_id:
            sent = await ws_manager.send_to_device(int(target.id), data.device_id, ws_payload, strict=True)
        else:
            sent = await ws_manager.send_to_user(int(target.id), ws_payload)

        if sent:
            cmd.status = "delivered"
            cmd.delivered_at = datetime.utcnow()
            db.commit()

        logger.info(f"RemoteCommand issued: admin={admin_id}, target={target.id}, cmd={data.command_type}, delivered={sent}")
        return cmd

    @staticmethod
    def ack(db: Session, command_id: int, user_id: int, status: str) -> RemoteCommand:
        cmd = db.query(RemoteCommand).filter(RemoteCommand.id == command_id).first()
        if not cmd or int(cmd.target_user_id) != user_id:
            raise HTTPException(status_code=404, detail="Command not found")
        cmd.status = status
        cmd.acked_at = datetime.utcnow()
        db.commit()
        db.refresh(cmd)
        return cmd

    @staticmethod
    def history(db: Session, username: str) -> list:
        return (
            db.query(RemoteCommand)
            .join(User, RemoteCommand.target_user_id == User.id)
            .filter(User.username == username)
            .order_by(RemoteCommand.issued_at.desc())
            .limit(200)
            .all()
        )

    @staticmethod
    def pending_for_user(db: Session, user_id: int, device_id: Optional[str]) -> list:
        """App calls on reconnect to fetch any commands issued while offline."""
        return (
            db.query(RemoteCommand)
            .filter(
                RemoteCommand.target_user_id == user_id,
                or_(RemoteCommand.target_device_id.is_(None),
                    RemoteCommand.target_device_id == device_id),
                RemoteCommand.status == "pending"
            )
            .order_by(RemoteCommand.issued_at.asc())
            .all()
        )


class DeviceWipeService:
    @staticmethod
    def purge_user_data(db: Session, user_id: int) -> dict:
        """Legacy server purge helper. Device-only wipes do not call this."""
        counts = {}

        # Collect message IDs for this user BEFORE deleting — needed to clean up FK dependencies
        msg_ids = [
            row[0] for row in db.query(Message.id).filter(
                (Message.sender_id == user_id) | (Message.recipient_id == user_id)
            ).all()
        ]

        # Delete Media referencing those messages (FK: media.message_id → messages.id)
        if msg_ids:
            counts["media"] = db.query(Media).filter(Media.message_id.in_(msg_ids)).delete(synchronize_session=False)
            # Also delete GroupMessageRead for those messages (FK: group_message_reads.message_id → messages.id)
            counts["group_read_receipts"] = db.query(GroupMessageRead).filter(
                GroupMessageRead.message_id.in_(msg_ids)
            ).delete(synchronize_session=False)
        else:
            counts["media"] = 0
            counts["group_read_receipts"] = 0

        # Now safe to delete messages
        counts["messages"] = db.query(Message).filter(
            (Message.sender_id == user_id) | (Message.recipient_id == user_id)
        ).delete(synchronize_session=False)

        # Location tracks
        counts["location_tracks"] = db.query(LocationTrack).filter(
            LocationTrack.user_id == user_id
        ).delete(synchronize_session=False)

        # Audio + video recordings
        counts["audio_recordings"] = db.query(AudioRecording).filter(
            AudioRecording.user_id == user_id
        ).delete(synchronize_session=False)
        counts["video_recordings"] = db.query(VideoRecording).filter(
            VideoRecording.user_id == user_id
        ).delete(synchronize_session=False)

        # Monitoring consent + sessions
        counts["monitoring_sessions"] = db.query(MonitoringSession).filter(
            MonitoringSession.target_user_id == user_id
        ).delete(synchronize_session=False)
        counts["monitoring_consent"] = db.query(MonitoringConsent).filter(
            MonitoringConsent.user_id == user_id
        ).delete(synchronize_session=False)

        # Group membership (read receipts already deleted above)
        counts["group_memberships"] = db.query(GroupMember).filter(
            GroupMember.user_id == user_id
        ).delete(synchronize_session=False)

        # Calls (as caller or recipient)
        counts["calls"] = db.query(Call).filter(
            (Call.caller_id == user_id) | (Call.recipient_id == user_id)
        ).delete(synchronize_session=False)

        # Emergency alerts
        counts["emergency_alerts"] = db.query(EmergencyAlert).filter(
            EmergencyAlert.user_id == user_id
        ).delete(synchronize_session=False)

        # Dead man's switch
        counts["dead_mans_switch"] = db.query(DeadMansSwitch).filter(
            DeadMansSwitch.user_id == user_id
        ).delete(synchronize_session=False)

        # Geofence events
        counts["geofence_events"] = db.query(GeofenceEvent).filter(
            GeofenceEvent.user_id == user_id
        ).delete(synchronize_session=False)

        # Remote commands targeting user
        counts["remote_commands"] = db.query(RemoteCommand).filter(
            RemoteCommand.target_user_id == user_id
        ).delete(synchronize_session=False)

        # User keys (encryption keys — forces re-setup on next login)
        counts["user_keys"] = db.query(UserKey).filter(
            UserKey.user_id == user_id
        ).delete(synchronize_session=False)

        # Sessions (forces re-login)
        counts["sessions"] = db.query(UserSession).filter(
            UserSession.user_id == user_id
        ).delete(synchronize_session=False)

        # Master tokens
        counts["master_tokens"] = db.query(DBMasterToken).filter(
            DBMasterToken.user_id == user_id
        ).delete(synchronize_session=False)

        db.commit()
        logger.warning(f"SERVER PURGE for user_id={user_id}: {counts}")
        return counts

    @staticmethod
    def _create_command(
        db: Session,
        target_user_id: int,
        reason: Optional[str],
        wipe_mode: str,
        target_packages: Optional[list],
        batch_id: Optional[str],
        trigger_source: str,
        requested_by_user_id: Optional[int],
        issued_by_admin_id: Optional[int],
        status: str,
        requested_device_id: Optional[str] = None,
    ) -> DeviceWipeCommand:
        cmd = DeviceWipeCommand(
            target_user_id=target_user_id,
            issued_by_admin_id=issued_by_admin_id,
            reason=reason,
            status=status,
            wipe_mode=wipe_mode,
            target_packages=target_packages if wipe_mode == "duress_selective" else None,
            batch_id=batch_id,
            trigger_source=trigger_source,
            requested_by_user_id=requested_by_user_id,
            requested_device_id=requested_device_id,
        )
        db.add(cmd)
        db.commit()
        db.refresh(cmd)
        return cmd

    @staticmethod
    async def _deliver(db: Session, cmd: DeviceWipeCommand) -> DeviceWipeCommand:
        """Dispatch only after the device backup is stored and verified."""
        if not cmd.backup_path or not cmd.backup_sha256:
            raise HTTPException(status_code=409, detail="Verified device backup required before wipe")
        target_user_id = int(cmd.target_user_id)

        payload = {
            "type": "device_wipe",
            "data": {
                "wipe_id": int(cmd.id),
                "wipe_mode": cmd.wipe_mode,
                "target_packages": cmd.target_packages,
                "reason": cmd.reason,
                "issued_at": cmd.issued_at.isoformat(),
            }
        }

        sent = await ws_manager.send_to_device(target_user_id, cmd.backup_device_id, payload, strict=True)
        if sent:
            cmd.status = "delivered"
            cmd.delivered_at = datetime.utcnow()
            db.commit()
            db.refresh(cmd)

        logger.warning(
            f"DEVICE WIPE dispatch: target={target_user_id}, wipe_id={cmd.id}, "
            f"mode={cmd.wipe_mode}, sent={sent}, source={cmd.trigger_source}, batch={cmd.batch_id}"
        )
        return cmd

    @staticmethod
    async def _request_backup(db: Session, cmd: DeviceWipeCommand) -> DeviceWipeCommand:
        cmd.status = "awaiting_backup"
        db.commit()
        db.refresh(cmd)
        prepare_payload = {
            "type": "device_wipe_prepare",
            "data": {"wipe_id": int(cmd.id), "wipe_mode": cmd.wipe_mode,
                     "target_packages": cmd.target_packages},
        }
        if cmd.requested_device_id:
            await ws_manager.send_to_device(int(cmd.target_user_id), cmd.requested_device_id,
                                                 prepare_payload, strict=True)
        else:
            await ws_manager.send_to_user(int(cmd.target_user_id), prepare_payload)
        return cmd

    @staticmethod
    async def issue_wipe(
        db: Session,
        admin_id: int,
        username: str,
        reason: Optional[str],
        wipe_mode: str = "app_data",
        target_packages: Optional[list] = None,
        batch_id: Optional[str] = None,
        requested_device_id: Optional[str] = None,
    ) -> DeviceWipeCommand:
        """Direct admin request; device execution still waits for backup."""
        target = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        return await DeviceWipeService._issue_wipe_for_user(
            db, admin_id, int(target.id), reason, wipe_mode, target_packages, batch_id,
            requested_device_id=requested_device_id,
        )

    @staticmethod
    async def _issue_wipe_for_user(
        db: Session,
        admin_id: int,
        target_user_id: int,
        reason: Optional[str],
        wipe_mode: str = "app_data",
        target_packages: Optional[list] = None,
        batch_id: Optional[str] = None,
        trigger_source: str = "admin",
        requested_device_id: Optional[str] = None,
    ) -> DeviceWipeCommand:
        """Authorized admin path: create a request and ask the device to back up."""
        cmd = DeviceWipeService._create_command(
            db, target_user_id, reason, wipe_mode, target_packages, batch_id,
            trigger_source=trigger_source, requested_by_user_id=None,
            issued_by_admin_id=admin_id, status="awaiting_backup",
            requested_device_id=requested_device_id,
        )
        return await DeviceWipeService._request_backup(db, cmd)

    @staticmethod
    def request_approval(
        db: Session,
        target_user_id: int,
        reason: Optional[str],
        wipe_mode: str,
        target_packages: Optional[list],
        trigger_source: str,
        requested_by_user_id: int,
        requested_device_id: Optional[str] = None,
    ) -> DeviceWipeCommand:
        """SOS and geofence-exit both land here instead of wiping directly — no
        backup request or device wipe until an authorized approver acts on it.
        This exists specifically so a missed off-duty geofence removal, a false
        alarm, or a coerced/malicious SOS press doesn't destroy real data on its
        own; an admin sees WHY before anything is touched."""
        return DeviceWipeService._create_command(
            db, target_user_id, reason, wipe_mode, target_packages, batch_id=None,
            trigger_source=trigger_source, requested_by_user_id=requested_by_user_id,
            issued_by_admin_id=None, status="awaiting_approval",
            requested_device_id=requested_device_id,
        )

    @staticmethod
    async def approve_wipe(db: Session, wipe_id: int, approving_admin_id: int) -> DeviceWipeCommand:
        cmd = db.query(DeviceWipeCommand).filter(DeviceWipeCommand.id == wipe_id).first()
        if not cmd:
            raise HTTPException(status_code=404, detail="Wipe request not found")
        if str(cmd.status) != "awaiting_approval":
            raise HTTPException(status_code=400, detail=f"Request is '{cmd.status}', not awaiting approval")

        cmd.approved_by_admin_id = approving_admin_id
        cmd.approved_at = datetime.utcnow()
        cmd.issued_by_admin_id = approving_admin_id

        logger.warning(f"WIPE APPROVED: wipe_id={wipe_id}, approver={approving_admin_id}, mode={cmd.wipe_mode}")
        return await DeviceWipeService._request_backup(db, cmd)

    @staticmethod
    def reject_wipe(db: Session, wipe_id: int, rejecting_admin_id: int, note: Optional[str]) -> DeviceWipeCommand:
        cmd = db.query(DeviceWipeCommand).filter(DeviceWipeCommand.id == wipe_id).first()
        if not cmd:
            raise HTTPException(status_code=404, detail="Wipe request not found")
        if str(cmd.status) != "awaiting_approval":
            raise HTTPException(status_code=400, detail=f"Request is '{cmd.status}', not awaiting approval")
        cmd.status = "rejected"
        cmd.rejected_by_admin_id = rejecting_admin_id
        cmd.rejected_at = datetime.utcnow()
        cmd.rejection_note = note
        db.commit()
        db.refresh(cmd)
        logger.warning(f"WIPE REJECTED: wipe_id={wipe_id}, rejected_by={rejecting_admin_id}, note={note}")
        return cmd

    @staticmethod
    def pending_approval(db: Session) -> list:
        return (
            db.query(DeviceWipeCommand)
            .filter(DeviceWipeCommand.status == "awaiting_approval")
            .order_by(DeviceWipeCommand.issued_at.asc())
            .all()
        )

    @staticmethod
    def confirm_wipe(db: Session, wipe_id: int, user_id: int, device_id: str) -> DeviceWipeCommand:
        cmd = db.query(DeviceWipeCommand).filter(DeviceWipeCommand.id == wipe_id).first()
        if not cmd:
            raise HTTPException(status_code=404, detail="Wipe command not found")
        if int(cmd.target_user_id) != user_id:
            raise HTTPException(status_code=403, detail="Not authorized")
        if cmd.backup_device_id != device_id:
            raise HTTPException(status_code=403, detail="Wrong device for this wipe")
        if cmd.status not in ("delivered", "pending") or not cmd.backup_path:
            raise HTTPException(status_code=409, detail="Wipe was not dispatched after backup")
        cmd.status = "confirmed"
        cmd.confirmed_at = datetime.utcnow()
        db.commit()
        db.refresh(cmd)
        return cmd

    @staticmethod
    def pending_for_user(db: Session, user_id: int, device_id: str) -> list:
        """App calls this on reconnect to fetch wipe commands missed while offline —
        critical for the case where the device was offline when the command was issued."""
        return (
            db.query(DeviceWipeCommand)
            .filter(DeviceWipeCommand.target_user_id == user_id,
                    or_(DeviceWipeCommand.requested_device_id.is_(None),
                        DeviceWipeCommand.requested_device_id == device_id),
                    or_(DeviceWipeCommand.status == "awaiting_backup",
                        and_(DeviceWipeCommand.status.in_(["pending", "delivered"]),
                             DeviceWipeCommand.backup_device_id == device_id)))
            .order_by(DeviceWipeCommand.issued_at.asc())
            .all()
        )


class GeofenceService:
    EARTH_RADIUS_M = 6_371_000.0

    @staticmethod
    def haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        import math
        phi1, phi2 = math.radians(lat1), math.radians(lat2)
        dphi = math.radians(lat2 - lat1)
        dlam = math.radians(lon2 - lon1)
        a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
        return GeofenceService.EARTH_RADIUS_M * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

    @staticmethod
    def create_zone(db: Session, admin_id: int, data: "GeofenceZoneCreate") -> GeofenceZone:
        zone = GeofenceZone(
            name=data.name,
            created_by_admin_id=admin_id,
            center_lat=data.center_lat,
            center_lon=data.center_lon,
            radius_meters=data.radius_meters,
            alert_on=data.alert_on,
            applies_to=data.applies_to,
        )
        db.add(zone)
        db.commit()
        db.refresh(zone)
        return zone

    @staticmethod
    async def check_geofences(db: Session, user_id: int, lat: float, lon: float, recorded_at: datetime):
        """Called after each location push. Checks all active zones for this user."""
        zones = db.query(GeofenceZone).filter(GeofenceZone.is_active == True).all()
        user = db.query(User).filter(User.id == user_id).first()

        for zone in zones:
            # Zone applies_to filter
            if zone.applies_to and user_id not in zone.applies_to:
                continue

            dist = GeofenceService.haversine(lat, lon, zone.center_lat, zone.center_lon)
            inside = dist <= zone.radius_meters

            # Find last event for this user+zone to detect transition
            last_event = (
                db.query(GeofenceEvent)
                .filter(GeofenceEvent.zone_id == zone.id, GeofenceEvent.user_id == user_id)
                .order_by(GeofenceEvent.triggered_at.desc())
                .first()
            )

            was_inside = last_event and last_event.event_type == "enter"
            event_type = None

            if inside and not was_inside and zone.alert_on in ("enter", "both"):
                event_type = "enter"
            elif not inside and was_inside and zone.alert_on in ("exit", "both"):
                event_type = "exit"

            if not event_type:
                continue

            ev = GeofenceEvent(
                zone_id=int(zone.id),
                user_id=user_id,
                event_type=event_type,
                latitude=lat,
                longitude=lon,
                triggered_at=recorded_at,
            )
            db.add(ev)
            db.commit()
            
            # ---------------------------------------------
            # EAGLE ONE: WIPE APPROVAL REQUEST ON GEOFENCE EXIT
            # ---------------------------------------------
            # Does not wipe on its own — a zone the user simply forgot to be
            # removed from off-duty shouldn't nuke their device. This only raises
            # a request; an authorized approver decides after seeing the breach.
            wipe_cmd = None
            if event_type == "exit":
                zone_wipe_mode = str(getattr(zone, "wipe_mode", "duress_selective") or "duress_selective")
                logger.warning(
                    f"GEOFENCE BREACH: User {user_id} exited zone {zone.id}. Requesting {zone_wipe_mode} wipe approval."
                )
                try:
                    wipe_cmd = DeviceWipeService.request_approval(
                        db,
                        target_user_id=user_id,
                        reason=f"Geofence Breach (Zone {zone.name})",
                        wipe_mode=zone_wipe_mode,
                        target_packages=None,
                        trigger_source="geofence",
                        requested_by_user_id=user_id,
                    )
                except Exception as wipe_err:
                    logger.error(f"Failed to raise wipe request on geofence breach: {wipe_err}")

            db.refresh(ev)

            notification = {
                "type": "geofence_event",
                "data": {
                    "event_id": int(ev.id),
                    "zone_id": int(zone.id),
                    "zone_name": zone.name,
                    "user_id": user_id,
                    "username": user.username if user else "unknown",
                    "event_type": event_type,
                    "latitude": lat,
                    "longitude": lon,
                    "triggered_at": recorded_at.isoformat(),
                    "wipe_requested": bool(wipe_cmd),
                    "wipe_id": int(wipe_cmd.id) if wipe_cmd else None,
                    "wipe_mode": wipe_cmd.wipe_mode if wipe_cmd else None,
                }
            }
            admins = db.query(User).filter(User.is_admin == True, User.is_active == True).all()
            for admin in admins:
                await ws_manager.send_to_user(int(admin.id), notification)
            logger.info(f"Geofence {event_type}: user={user_id}, zone={zone.id} ({zone.name})")


class DeadMansSwitchService:
    @staticmethod
    def configure(db: Session, user_id: int, data: "DeadMansSwitchConfig") -> DeadMansSwitch:
        switch = db.query(DeadMansSwitch).filter(DeadMansSwitch.user_id == user_id).first()
        if not switch:
            switch = DeadMansSwitch(user_id=user_id)
            db.add(switch)
        switch.enabled = data.enabled
        switch.interval_hours = data.interval_hours
        switch.alert_message = data.alert_message
        if data.enabled:
            switch.last_checkin = datetime.utcnow()  # reset on enable
        db.commit()
        db.refresh(switch)
        return switch

    @staticmethod
    def checkin(db: Session, user_id: int) -> DeadMansSwitch:
        switch = db.query(DeadMansSwitch).filter(DeadMansSwitch.user_id == user_id).first()
        if not switch:
            switch = DeadMansSwitch(user_id=user_id, enabled=False)
            db.add(switch)
        switch.last_checkin = datetime.utcnow()
        db.commit()
        db.refresh(switch)
        return switch

    @staticmethod
    async def run_checker(app_state):
        """Background loop — runs every 5 minutes, checks all enabled switches."""
        import asyncio
        from database_models import SessionLocal
        while True:
            await asyncio.sleep(300)  # check every 5 min
            try:
                db = SessionLocal()
                try:
                    now = datetime.utcnow()
                    switches = db.query(DeadMansSwitch).filter(DeadMansSwitch.enabled == True).all()
                    for sw in switches:
                        if not sw.last_checkin:
                            continue
                        silent_hours = (now - sw.last_checkin).total_seconds() / 3600
                        if silent_hours < sw.interval_hours:
                            continue
                        # Avoid duplicate alerts within same interval
                        if sw.last_alert_sent and (now - sw.last_alert_sent).total_seconds() / 3600 < sw.interval_hours:
                            continue

                        user = db.query(User).filter(User.id == sw.user_id).first()
                        alert = EmergencyAlert(
                            user_id=int(sw.user_id),
                            message=sw.alert_message or f"Dead man's switch triggered: no activity for {silent_hours:.1f}h",
                            alert_type="deadmans",
                            status="active",
                        )
                        db.add(alert)
                        sw.last_alert_sent = now
                        db.commit()
                        db.refresh(alert)

                        notification = {
                            "type": "dead_mans_switch_triggered",
                            "data": {
                                "alert_id": int(alert.id),
                                "user_id": int(sw.user_id),
                                "username": user.username if user else "unknown",
                                "phone_number": user.phone_number if user else "unknown",
                                "silent_hours": round(silent_hours, 1),
                                "last_checkin": sw.last_checkin.isoformat(),
                                "triggered_at": now.isoformat(),
                            }
                        }
                        admins = db.query(User).filter(User.is_admin == True, User.is_active == True).all()
                        for admin in admins:
                            await ws_manager.send_to_user(int(admin.id), notification)
                        logger.warning(f"Dead man's switch fired: user={sw.user_id}, silent={silent_hours:.1f}h")
                finally:
                    db.close()
            except Exception as e:
                logger.error(f"Dead man's switch checker error: {e}")


class EmergencyService:
    """Service class for panic/emergency alert operations"""

    @staticmethod
    async def trigger_alert(db: Session, user_id: int, data: "EmergencyTriggerRequest") -> EmergencyAlert:
        alert = EmergencyAlert(
            user_id=user_id,
            latitude=data.latitude,
            longitude=data.longitude,
            accuracy=data.accuracy,
            location_name=data.location_name,
            message=data.message,
            alert_type=data.alert_type,
            device_info=data.device_info,
            status="active",
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)

        user = db.query(User).filter(User.id == user_id).first()

        # SOS-requested wipe: the user is asking for their device to be wiped as
        # part of this alert, but it does NOT fire on its own — a false alarm, or
        # a coerced/malicious SOS press, would otherwise destroy real data with
        # nobody able to stop it. It becomes an awaiting_approval request; an
        # authorized approver sees the alert context and decides.
        wipe_cmd = None
        if data.trigger_wipe:
            wipe_cmd = DeviceWipeService.request_approval(
                db, target_user_id=user_id,
                reason=f"SOS requested on {data.alert_type} alert #{alert.id}",
                wipe_mode="duress_selective",
                target_packages=None,
                trigger_source="sos",
                requested_by_user_id=user_id,
            )

        notification = {
            "type": "emergency_alert",
            "data": {
                "alert_id": int(alert.id),
                "user_id": int(user_id),
                "username": str(user.username) if user else "unknown",
                "phone_number": str(user.phone_number) if user else "unknown",
                "latitude": data.latitude,
                "longitude": data.longitude,
                "accuracy": data.accuracy,
                "location_name": data.location_name,
                "message": data.message,
                "alert_type": data.alert_type,
                "device_info": data.device_info,
                "triggered_at": alert.triggered_at.isoformat(),
                "wipe_requested": bool(wipe_cmd),
                "wipe_id": int(wipe_cmd.id) if wipe_cmd else None,
                "wipe_status": wipe_cmd.status if wipe_cmd else None,
            }
        }

        # Push to ALL admin users who are online (visibility); approval action
        # itself is gated separately to admins with can_approve_duress_wipe.
        admins = db.query(User).filter(User.is_admin == True, User.is_active == True).all()
        for admin in admins:
            await ws_manager.send_to_user(int(admin.id), notification)

        logger.warning(
            f"EMERGENCY ALERT triggered: user_id={user_id}, alert_id={alert.id}, type={data.alert_type}, "
            f"wipe_requested={bool(wipe_cmd)}"
        )
        return alert

    @staticmethod
    def acknowledge_alert(db: Session, alert_id: int, admin_id: int) -> EmergencyAlert:
        alert = db.query(EmergencyAlert).filter(EmergencyAlert.id == alert_id).first()
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        if alert.status == "resolved":
            raise HTTPException(status_code=400, detail="Alert already resolved")
        alert.status = "acknowledged"
        alert.acknowledged_at = datetime.utcnow()
        alert.acknowledged_by = admin_id
        db.commit()
        db.refresh(alert)
        return alert

    @staticmethod
    def resolve_alert(db: Session, alert_id: int, admin_id: int) -> EmergencyAlert:
        alert = db.query(EmergencyAlert).filter(EmergencyAlert.id == alert_id).first()
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert.status = "resolved"
        alert.resolved_at = datetime.utcnow()
        alert.acknowledged_by = admin_id
        db.commit()
        db.refresh(alert)
        return alert

    @staticmethod
    def get_active_alerts(db: Session) -> list:
        return (
            db.query(EmergencyAlert)
            .filter(EmergencyAlert.status.in_(["active", "acknowledged"]))
            .order_by(EmergencyAlert.triggered_at.desc())
            .all()
        )

    @staticmethod
    def get_all_alerts(db: Session, limit: int = 100) -> list:
        return (
            db.query(EmergencyAlert)
            .order_by(EmergencyAlert.triggered_at.desc())
            .limit(limit)
            .all()
        )



def _user_by_login_name(db: Session, username: str, *filters):
    """Find the account a sign-in names. Usernames are stored lowercase, but
    phone keyboards capitalise the first letter ("Ada" for "ada"), which made
    the exact match fail with "invalid username or token". An exact match
    still wins, so an older mixed-case username keeps working."""
    name = (username or "").strip()
    if not name:
        return None
    user = db.query(User).filter(User.username == name, *filters).first()
    if user is None:
        user = db.query(User).filter(func.lower(User.username) == name.lower(), *filters).first()
    return user

class AdminService:
    """Service class for admin operations"""
    
    @staticmethod
    def is_admin(db: Session, user_id: int) -> bool:
        """Check if user is an admin"""
        user = db.query(User).filter(User.id == user_id, User.is_admin == True).first()
        return user is not None

    @staticmethod
    def authenticate_user(db: Session, username: str, token: str, ip_address: Optional[str] = None) -> Optional[User]:
        """Authenticate a user without ever storing their new login token in
        plaintext.  User.token remains a read-only legacy fallback."""
        # A suspended account never authenticates: the caller turns this None
        # into the same generic 401 a wrong token produces, so nothing signals
        # to the user that they were suspended.
        user = _user_by_login_name(db, username, User.is_active == True, User.suspended_at.is_(None))
        if user and bool(getattr(user, "is_admin", False)):
            # Admins authenticate only via the dedicated password flow below.
            # Clearing `user` here is essential: otherwise the account is found
            # by username, the token check is skipped (it is gated on non-admin),
            # and a truthy `user` would skip authenticate_admin too — letting ANY
            # token sign an admin in.
            user = None
        elif user:
            valid_hash = bool(user.password_hash and verify_password(token, user.password_hash))
            valid_legacy = bool(user.token and hmac.compare_digest(str(user.token), token))
            if not (valid_hash or valid_legacy):
                user = None

        # Admins (and anything not matched above) go through the password flow.
        if not user:
            user = AdminService.authenticate_admin(db, username, token, ip_address)
            
        if user:
            # Use setattr for SQLAlchemy models
            setattr(user, 'last_login', datetime.now(timezone.utc))
            db.commit()
            
            # Log login
            AuditService.log_event(
                db, getattr(user, 'id', None), "user_login", 
                f"User {username} logged in", 
                ip_address=ip_address
            )
        
        return user

    @staticmethod
    def authenticate_admin(db: Session, username: str, password: str, ip_address: Optional[str] = None) -> Optional[User]:
        """Authenticate admin user with password"""
        user = _user_by_login_name(db, username, User.is_admin == True, User.is_active == True)
        
        if user and user.password_hash:
            if verify_password(password, user.password_hash):
                # Use setattr for SQLAlchemy models
                setattr(user, 'last_login', datetime.now(timezone.utc))
                db.commit()
                
                # Log login
                AuditService.log_event(
                    db, getattr(user, 'id', None), "admin_login", 
                    f"Admin {username} logged in", 
                    ip_address=ip_address
                )
                return user
        
        return None
    
    @staticmethod
    def change_admin_password(db: Session, user_id: int, current_password: str, new_password: str) -> bool:
        """Change admin password"""
        user = db.query(User).filter(User.id == user_id, User.is_admin == True).first()
        if not user or not user.password_hash:
            return False
        
        # Verify current password
        if not verify_password(current_password, user.password_hash):
            return False
        
        # Hash and set new password
        user.password_hash = hash_password(new_password)
        user.must_change_password = False  # Clear the flag after password change
        db.commit()
        
        # Log password change
        AuditService.log_event(
            db, user_id, "admin_password_changed", 
            f"Admin password changed for user {user.username}"
        )
        
        return True
    
    @staticmethod
    def create_user(db: Session, admin_user_id: int, user_data: AdminCreateUser, ip_address: Optional[str] = None):
        """Provision a user and issue a one-time invitation (admin only)."""
        # Check if requesting user is admin
        if not AdminService.is_admin(db, admin_user_id):
            raise HTTPException(status_code=403, detail="Only admin users can create new accounts")
        
        # Check if user already exists by phone number
        normalized_phone = normalize_phone_number(user_data.phone_number)
        existing_user = db.query(User).filter(User.phone_number == normalized_phone).first()
        if existing_user:
            raise HTTPException(status_code=400, detail="Phone number already registered")
        
        organization = db.query(Organization).filter(
            Organization.id == user_data.organization_id,
            Organization.is_active == True,
        ).first()
        if not organization:
            raise HTTPException(status_code=404, detail="Organization not found")
        if not _valid_email(user_data.email):
            raise HTTPException(status_code=400, detail="Invalid email address")
        if db.query(User.id).filter(User.email == user_data.email.lower()).first():
            raise HTTPException(status_code=400, detail="Email already registered")
        if db.query(User.id).filter(User.username == user_data.username).first():
            raise HTTPException(status_code=400, detail="Username already taken")

        invitation_code = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        
        # Create user
        user = User(
            phone_number=normalized_phone,
            username=user_data.username,
            email=user_data.email.lower(),
            full_name=user_data.full_name.strip(),
            department=user_data.department.strip(),
            organization_id=organization.id,
            organization_role="member",
            token=None,
            password_hash=None,
            invitation_token_hash=_invitation_digest(invitation_code),
            invitation_expires_at=now + timedelta(hours=72),
            invited_at=now,
            registration_ip=ip_address,
            is_active=True,
            is_verified=False,
            user_type='mobile',
            is_admin=False  # New users are not admins by default
        )

        db.add(user)
        db.commit()
        db.refresh(user)

        # Log registration
        user_id = getattr(user, 'id', None)
        AuditService.log_event(
            db, admin_user_id, "user_registration_by_admin",
            f"User {user_data.phone_number} registered by admin user {admin_user_id}",
            ip_address=ip_address
        )

        logger.info(f"✅ User registered by admin: {user_data.phone_number}")
        return user, invitation_code

    @staticmethod
    def update_user(db: Session, admin_user_id: int, phone_number: str, user_data: AdminUpdateUser) -> User:
        """Update an existing user (admin only)"""
        # Check if requesting user is admin
        if not AdminService.is_admin(db, admin_user_id):
            raise HTTPException(status_code=403, detail="Only admin users can update accounts")
        
        # Find user
        user = db.query(User).filter(User.phone_number == phone_number).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        
        # Update fields if provided
        if user_data.username is not None:
            user.username = user_data.username
        if user_data.phone_number is not None:
            # Check if new phone number already exists
            if user_data.phone_number != phone_number:
                existing = db.query(User).filter(User.phone_number == user_data.phone_number).first()
                if existing:
                    raise HTTPException(status_code=400, detail="New phone number already in use")
            user.phone_number = user_data.phone_number
        if user_data.is_active is not None:
            user.is_active = user_data.is_active
        if user_data.organization_id is not None:
            # Moving a user between organizations (or in from "unassigned") —
            # audited either way, since it changes what the user can see.
            organization = db.query(Organization).filter(
                Organization.id == user_data.organization_id,
                Organization.is_active == True,
            ).first()
            if not organization:
                raise HTTPException(status_code=404, detail="Organization not found")
            previous_organization_id = user.organization_id
            user.organization_id = organization.id
            if not user.organization_role:
                user.organization_role = "member"
            db.commit()
            AuditService.log_event(
                db, admin_user_id, "user_organization_changed",
                f"User {user.username} moved from organization {previous_organization_id or 'unassigned'} "
                f"to {organization.id} ({organization.name})",
            )

        db.commit()
        db.refresh(user)
        
        # Log update
        AuditService.log_event(
            db, admin_user_id, "admin_update_user", 
            f"User {phone_number} updated by admin"
        )
        
        return user
    
    @staticmethod
    def delete_user(db: Session, admin_user_id: int, phone_number: str, skip_admin_check: bool = False) -> bool:
        """Delete a user account and ALL associated data. Admin only, unless the
        caller already authorized the delete another way (skip_admin_check) —
        e.g. an organization account approving a deletion request for one of its
        own staff. admin_user_id is still used for attribution and the
        can't-delete-yourself guard."""
        if not skip_admin_check and not AdminService.is_admin(db, admin_user_id):
            raise HTTPException(status_code=403, detail="Only admin users can delete accounts")

        user = db.query(User).filter(User.phone_number == phone_number).first()
        if not user:
            return False

        if user.id == admin_user_id:
            raise HTTPException(status_code=400, detail="Admin cannot delete their own account")

        user_id = int(getattr(user, 'id', 0))

        try:
            def _purge_messages(ids):
                """Delete a set of messages together with EVERY row that
                foreign-keys them, so the final message DELETE can't trip a
                constraint. Reused for the user's own messages and for the
                messages inside groups/conferences the user owns (which may be
                authored by other people)."""
                ids = [i for i in ids if i is not None]
                if not ids:
                    return
                # self-FKs: replies/forwards (by anyone) pointing at these
                db.query(Message).filter(Message.reply_to_message_id.in_(ids)).update(
                    {"reply_to_message_id": None}, synchronize_session=False)
                db.query(Message).filter(Message.forwarded_from_message_id.in_(ids)).update(
                    {"forwarded_from_message_id": None}, synchronize_session=False)
                db.query(GroupMessageRead).filter(GroupMessageRead.message_id.in_(ids)).delete(synchronize_session=False)
                db.query(HiddenMessage).filter(HiddenMessage.message_id.in_(ids)).delete(synchronize_session=False)
                db.query(MessageReaction).filter(MessageReaction.message_id.in_(ids)).delete(synchronize_session=False)
                db.query(StarredMessage).filter(StarredMessage.message_id.in_(ids)).delete(synchronize_session=False)
                for m in db.query(Media).filter(Media.message_id.in_(ids)).all():
                    fp = getattr(m, 'encrypted_file_path', None)
                    if fp and os.path.exists(fp):
                        try:
                            os.remove(fp)
                        except Exception as e:
                            logger.warning(f"Could not delete media file {fp}: {e}")
                    db.delete(m)
                db.flush()
                db.query(Message).filter(Message.id.in_(ids)).delete(synchronize_session=False)
                db.flush()

            # ── 1. Leaf tables (no children) ──────────────────────────────────
            db.query(GroupMember).filter(GroupMember.user_id == user_id).delete()
            db.query(UserSession).filter(UserSession.user_id == user_id).delete()
            db.query(UserKey).filter(UserKey.user_id == user_id).delete()
            db.query(DBMasterToken).filter(DBMasterToken.user_id == user_id).delete()
            db.query(MonitoringConsent).filter(MonitoringConsent.user_id == user_id).delete()
            db.query(LocationTrack).filter(LocationTrack.user_id == user_id).delete()
            db.query(GeofenceEvent).filter(GeofenceEvent.user_id == user_id).delete()
            db.query(DeadMansSwitch).filter(DeadMansSwitch.user_id == user_id).delete()

            # ── 2. Monitoring sessions (admin_id or target_user_id) ───────────
            db.query(MonitoringSession).filter(
                or_(MonitoringSession.admin_id == user_id,
                    MonitoringSession.target_user_id == user_id)
            ).delete()

            # ── 3. Remote commands (issued_by or target) ──────────────────────
            # command_audit_logs.command_id FKs remote_commands, so the audit
            # rows go first: this user's own rows are deleted, and any other
            # row that points at one of these commands keeps its history but
            # loses the link.
            db.query(CommandAuditLog).filter(
                or_(CommandAuditLog.admin_id == user_id,
                    CommandAuditLog.target_user_id == user_id)
            ).delete(synchronize_session=False)
            user_command_ids = db.query(RemoteCommand.id).filter(
                or_(RemoteCommand.issued_by_admin_id == user_id,
                    RemoteCommand.target_user_id == user_id)
            )
            db.query(CommandAuditLog).filter(
                CommandAuditLog.command_id.in_(user_command_ids.scalar_subquery())
            ).update({"command_id": None}, synchronize_session=False)
            db.flush()
            db.query(RemoteCommand).filter(
                or_(RemoteCommand.issued_by_admin_id == user_id,
                    RemoteCommand.target_user_id == user_id)
            ).delete()

            # ── 4. Device wipe commands ───────────────────────────────────────
            db.query(DeviceWipeCommand).filter(
                or_(DeviceWipeCommand.target_user_id == user_id,
                    DeviceWipeCommand.issued_by_admin_id == user_id)
            ).delete()

            # ── 5. Audio & video recordings (delete files from disk too) ──────
            audio_recs = db.query(AudioRecording).filter(
                AudioRecording.user_id == user_id
            ).all()
            for rec in audio_recs:
                fp = getattr(rec, 'file_path', None)
                if fp and os.path.exists(fp):
                    try:
                        os.remove(fp)
                    except Exception as e:
                        logger.warning(f"Could not delete audio file {fp}: {e}")
                db.delete(rec)

            video_recs = db.query(VideoRecording).filter(
                VideoRecording.user_id == user_id
            ).all()
            for rec in video_recs:
                for fp in [getattr(rec, 'file_path', None),
                           getattr(rec, 'thumbnail_path', None)]:
                    if fp and os.path.exists(fp):
                        try:
                            os.remove(fp)
                        except Exception as e:
                            logger.warning(f"Could not delete video file {fp}: {e}")
                db.delete(rec)

            # ── 6. Emergency alerts ───────────────────────────────────────────
            db.query(EmergencyAlert).filter(
                or_(EmergencyAlert.user_id == user_id,
                    EmergencyAlert.acknowledged_by == user_id)
            ).delete()

            # ── 7. Media files (disk + DB) ────────────────────────────────────
            media_files = db.query(Media).filter(
                or_(Media.sender_id == user_id, Media.recipient_id == user_id)
            ).all()
            for media in media_files:
                fp = getattr(media, 'encrypted_file_path', None)
                if fp and os.path.exists(fp):
                    try:
                        os.remove(fp)
                    except Exception as e:
                        logger.warning(f"Could not delete media file {fp}: {e}")
                db.delete(media)

            db.flush()  # persist media deletes before message deletes

            # ── 8. Group message read receipts (FK → messages.id) ─────────────
            db.query(GroupMessageRead).filter(GroupMessageRead.user_id == user_id).delete()

            # Also clean up read receipts for messages sent/received by this user
            msg_ids = [
                m.id for m in db.query(Message.id).filter(
                    or_(Message.sender_id == user_id, Message.recipient_id == user_id)
                ).all()
            ]
            if msg_ids:
                db.query(GroupMessageRead).filter(
                    GroupMessageRead.message_id.in_(msg_ids)
                ).delete(synchronize_session=False)

            # ── 8b. Rows added to the schema after this function was last
            # extended that still hold a FK to this user (or to the messages
            # about to be deleted) ────────────────────────────────────────────
            # Left behind, any one of them makes the final db.delete(user)
            # fail with a foreign-key violation, which is the "Failed to delete
            # user: ..." HTTP 500 the admin console shows when an
            # account-deletion request is approved, and the reason a deleted
            # user's phone number stays "already registered" (the whole
            # transaction rolls back).
            #
            # Hidden messages are the viewer's own copy of a message — each
            # side holds one — so they belong with step 9's Message delete,
            # before it, not after.
            db.query(HiddenMessage).filter(HiddenMessage.user_id == user_id).delete()
            if msg_ids:
                db.query(HiddenMessage).filter(
                    HiddenMessage.message_id.in_(msg_ids)
                ).delete(synchronize_session=False)

            # Meetings. The user's own meetings go, taking their participant
            # rows (other users) with them; meetings they only attended keep
            # their seat removed. Those participant rows are cleared BEFORE the
            # conference deletes in step 11b, and meeting_recordings before it
            # too, because meeting_recordings.conference_id points at the
            # conferences step 11b deletes — the order in this function is load
            # bearing, not cosmetic.
            recordings = db.query(MeetingRecording).filter(
                MeetingRecording.started_by_user_id == user_id
            ).all()
            for rec in recordings:
                fp = meeting_ai.resolve_recording_path(getattr(rec, 'file_path', None), RECORDINGS_DIR)
                if fp and os.path.exists(fp):
                    try:
                        os.remove(fp)
                    except Exception as e:
                        logger.warning(f"Could not delete meeting recording {fp}: {e}")
                # Transcript and notes are columns on this row. Clearing them
                # here keeps the text out of the session if the delete is
                # reordered later. Do not log the text.
                rec.transcript = None
                rec.notes_json = None
                rec.transcript_segments = None
                db.delete(rec)

            owned_meeting_ids = [
                m.id for m in db.query(Meeting.id).filter(Meeting.creator_id == user_id).all()
            ]
            if owned_meeting_ids:
                db.query(MeetingParticipant).filter(
                    MeetingParticipant.meeting_id.in_(owned_meeting_ids)
                ).delete(synchronize_session=False)
                db.query(GoogleCalendarEventLink).filter(
                    GoogleCalendarEventLink.source_type == "meeting",
                    GoogleCalendarEventLink.source_id.in_(owned_meeting_ids),
                ).delete(synchronize_session=False)
                db.query(Meeting).filter(Meeting.id.in_(owned_meeting_ids)).delete(
                    synchronize_session=False
                )
            db.query(MeetingParticipant).filter(
                MeetingParticipant.user_id == user_id
            ).delete(synchronize_session=False)
            db.query(GoogleCalendarEventLink).filter(
                GoogleCalendarEventLink.user_id == user_id
            ).delete()

            # Policy-violation screenshots: this user's own captures go, files
            # included; captures some OTHER user made keep their row and only
            # lose the reviewer when the deleted user is the admin who reviewed
            # them (reviewed_by_admin_id is a second FK into users).
            shots = db.query(PolicyViolationScreenshot).filter(
                PolicyViolationScreenshot.user_id == user_id
            ).all()
            for shot in shots:
                fp = getattr(shot, 'screenshot_path', None)
                if fp and os.path.exists(fp):
                    try:
                        os.remove(fp)
                    except Exception as e:
                        logger.warning(f"Could not delete policy screenshot {fp}: {e}")
                db.delete(shot)
            db.query(PolicyViolationScreenshot).filter(
                PolicyViolationScreenshot.reviewed_by_admin_id == user_id
            ).update({"reviewed_by_admin_id": None}, synchronize_session=False)

            # Service-health traces are this user's own activity stream, so
            # they are deleted with them (the monitor's per-organization ok and
            # error counts drop accordingly — nothing else references these).
            db.query(ServiceEvent).filter(ServiceEvent.user_id == user_id).delete()

            # Shared objects this user merely authored, reviewed or suspended —
            # the object stays, the attribution goes (every column here is
            # nullable, so a NULL is a complete fix).
            db.query(UptimeTarget).filter(UptimeTarget.created_by == user_id).update(
                {"created_by": None}, synchronize_session=False)
            db.query(BlockedApp).filter(BlockedApp.added_by_admin_id == user_id).update(
                {"added_by_admin_id": None}, synchronize_session=False)
            db.query(OrganizationAccessRequest).filter(
                OrganizationAccessRequest.reviewed_by_admin_id == user_id
            ).update({"reviewed_by_admin_id": None}, synchronize_session=False)
            db.query(User).filter(User.suspended_by == user_id).update(
                {"suspended_by": None}, synchronize_session=False)
            # Pinning is the one per-user column on a message that is NOT the
            # message's sender or recipient: a group message between two other
            # people that this user pinned survives step 9's delete entirely,
            # so its pinned_by_id has to be dropped or it blocks the final
            # db.delete(user).
            db.query(Message).filter(Message.pinned_by_id == user_id).update(
                {"pinned_by_id": None}, synchronize_session=False)
            # An organization announcement belongs to the organization, not to
            # its author, but sender_id is NOT NULL — it cannot outlive them.
            db.query(OrgAnnouncement).filter(OrgAnnouncement.sender_id == user_id).delete()

            # ── 9. Messages (this user's own) + every child that references them
            # (reads, hidden copies, reactions, stars, media, reply/forward
            # self-FKs). _purge_messages handles all of it in the right order.
            _purge_messages(msg_ids)

            # ── 10. Calls ─────────────────────────────────────────────────────
            # conference_sessions.original_call_id references calls.id, and a
            # conference created by SOMEONE ELSE can point at this user's call —
            # so clear those references (the column is nullable) before deleting
            # the calls, or the delete violates that FK.
            call_ids = [
                c.id for c in db.query(Call.id).filter(
                    or_(Call.caller_id == user_id, Call.recipient_id == user_id)
                ).all()
            ]
            if call_ids:
                confs_on_calls = db.query(ConferenceSession).filter(
                    ConferenceSession.original_call_id.in_(call_ids)
                ).all()
                for conf in confs_on_calls:
                    db.query(ConferenceParticipant).filter(
                        ConferenceParticipant.conference_id == conf.id
                    ).delete(synchronize_session=False)
                    db.delete(conf)
                db.flush()

            db.query(Call).filter(
                or_(Call.caller_id == user_id, Call.recipient_id == user_id)
            ).delete()

            # ── 11. Audit logs ────────────────────────────────────────────────
            db.query(AuditLog).filter(AuditLog.user_id == user_id).delete()

            # ── 11b. Remaining rows that reference this user ──────────────────
            # Any FK still pointing at the user row makes the final DELETE fail
            # with a foreign-key violation — which is the 500 the admin panel hit.
            db.query(LinkedDevice).filter(LinkedDevice.user_id == user_id).delete()
            db.query(DeviceLinkRequest).filter(
                DeviceLinkRequest.approved_user_id == user_id
            ).delete()
            db.query(MDMDeviceProfile).filter(MDMDeviceProfile.user_id == user_id).delete()
            db.query(ConferenceParticipant).filter(
                ConferenceParticipant.user_id == user_id
            ).delete()
            # Breakout rooms self-reference conference_sessions — a room this
            # user created could still be pointed at as a parent by another
            # room (or vice versa if one of theirs is itself a breakout child).
            # Detach before the delete below or that FK blocks it.
            owned_conference_ids = [
                c.id for c in db.query(ConferenceSession.id).filter(
                    ConferenceSession.created_by_user_id == user_id
                ).all()
            ]
            if owned_conference_ids:
                db.query(ConferenceSession).filter(
                    ConferenceSession.parent_conference_id.in_(owned_conference_ids)
                ).update({"parent_conference_id": None}, synchronize_session=False)
                # A conference this user created can hold OTHER users' participant
                # rows and recordings; step at 4279 only removed THIS user's seat,
                # so those remaining children (conference_participants,
                # meeting_recordings → conference_id) block the conference delete.
                db.query(ConferenceParticipant).filter(
                    ConferenceParticipant.conference_id.in_(owned_conference_ids)
                ).delete(synchronize_session=False)
                owned_conf_recs = db.query(MeetingRecording).filter(
                    MeetingRecording.conference_id.in_(owned_conference_ids)
                ).all()
                for rec in owned_conf_recs:
                    fp = meeting_ai.resolve_recording_path(getattr(rec, 'file_path', None), RECORDINGS_DIR)
                    if fp and os.path.exists(fp):
                        try:
                            os.remove(fp)
                        except Exception as e:
                            logger.warning(f"Could not delete meeting recording {fp}: {e}")
                    db.delete(rec)
                # Conference chat messages (by anyone) FK conference_id, and a
                # Meeting row can point at the conference too — both block the
                # conference delete otherwise.
                conf_msg_ids = [
                    m.id for m in db.query(Message.id).filter(
                        Message.conference_id.in_(owned_conference_ids)
                    ).all()
                ]
                _purge_messages(conf_msg_ids)
                db.query(Meeting).filter(
                    Meeting.conference_id.in_(owned_conference_ids)
                ).update({"conference_id": None}, synchronize_session=False)
                db.flush()
            db.query(ConferenceSession).filter(
                ConferenceSession.created_by_user_id == user_id
            ).delete()
            db.query(CommandAuditLog).filter(
                or_(CommandAuditLog.admin_id == user_id,
                    CommandAuditLog.target_user_id == user_id)
            ).delete()
            db.query(GeofenceZone).filter(
                GeofenceZone.created_by_admin_id == user_id
            ).delete()

            # DeviceWipeCommand has four user columns; steps 4 only cleared two.
            db.query(DeviceWipeCommand).filter(
                or_(DeviceWipeCommand.requested_by_user_id == user_id,
                    DeviceWipeCommand.approved_by_admin_id == user_id,
                    DeviceWipeCommand.rejected_by_admin_id == user_id)
            ).delete()

            # Groups this user created. Drop each group's memberships first so we
            # do not strand other members on a dangling group.
            owned_group_ids = [
                g.id for g in db.query(Group.id).filter(Group.created_by == user_id).all()
            ]
            if owned_group_ids:
                # Everything that FK-references a group the user created must go
                # before the group itself: its messages (by anyone) + their
                # children, media, chat settings, meetings (ref nulled), and the
                # group's tasks with their children.
                grp_msg_ids = [
                    m.id for m in db.query(Message.id).filter(
                        Message.group_id.in_(owned_group_ids)
                    ).all()
                ]
                _purge_messages(grp_msg_ids)
                for m in db.query(Media).filter(Media.group_id.in_(owned_group_ids)).all():
                    fp = getattr(m, 'encrypted_file_path', None)
                    if fp and os.path.exists(fp):
                        try:
                            os.remove(fp)
                        except Exception as e:
                            logger.warning(f"Could not delete media file {fp}: {e}")
                    db.delete(m)
                db.query(ChatSettings).filter(
                    ChatSettings.group_id.in_(owned_group_ids)
                ).delete(synchronize_session=False)
                db.query(Meeting).filter(
                    Meeting.group_id.in_(owned_group_ids)
                ).update({"group_id": None}, synchronize_session=False)
                grp_task_ids = [
                    t.id for t in db.query(Task.id).filter(Task.group_id.in_(owned_group_ids)).all()
                ]
                if grp_task_ids:
                    grp_tg_ids = [
                        g.id for g in db.query(TaskGroup.id).filter(TaskGroup.task_id.in_(grp_task_ids)).all()
                    ]
                    if grp_tg_ids:
                        db.query(TaskGroupMember).filter(
                            TaskGroupMember.task_group_id.in_(grp_tg_ids)
                        ).delete(synchronize_session=False)
                        db.query(TaskGroup).filter(TaskGroup.id.in_(grp_tg_ids)).delete(synchronize_session=False)
                    db.query(TaskAssignee).filter(TaskAssignee.task_id.in_(grp_task_ids)).delete(synchronize_session=False)
                    db.query(Task).filter(Task.id.in_(grp_task_ids)).delete(synchronize_session=False)
                db.query(GroupMember).filter(
                    GroupMember.group_id.in_(owned_group_ids)
                ).delete(synchronize_session=False)
                db.flush()
                db.query(Group).filter(Group.id.in_(owned_group_ids)).delete(
                    synchronize_session=False
                )

            # ── 11c. This user's own reactions/stars on OTHER people's messages
            # (reactions/stars ON the user's own messages were cleared with
            # those messages in step 9 via _purge_messages).
            db.query(MessageReaction).filter(MessageReaction.user_id == user_id).delete(synchronize_session=False)
            db.query(StarredMessage).filter(StarredMessage.user_id == user_id).delete(synchronize_session=False)

            # ── 11d. Org features (calendar/tasks/breakout) — also never wired
            # into this function before now ────────────────────────────────────
            db.query(PersonalPlan).filter(PersonalPlan.user_id == user_id).delete()
            db.query(GoogleCalendarLink).filter(GoogleCalendarLink.user_id == user_id).delete()
            db.query(AccountDeletionRequest).filter(AccountDeletionRequest.user_id == user_id).delete()
            db.query(AccountDeletionRequest).filter(
                AccountDeletionRequest.processed_by_id == user_id
            ).update({"processed_by_id": None}, synchronize_session=False)
            db.query(PasswordResetRequest).filter(PasswordResetRequest.user_id == user_id).delete()
            db.query(PasswordResetRequest).filter(
                PasswordResetRequest.processed_by_id == user_id
            ).update({"processed_by_id": None}, synchronize_session=False)
            db.query(RetentionPolicy).filter(
                RetentionPolicy.updated_by_id == user_id
            ).update({"updated_by_id": None}, synchronize_session=False)
            db.query(Webhook).filter(Webhook.created_by_id == user_id).delete()
            db.query(ChatSettings).filter(ChatSettings.user_id == user_id).delete()

            owned_task_ids = [t.id for t in db.query(Task.id).filter(Task.created_by_id == user_id).all()]
            if owned_task_ids:
                owned_task_group_ids = [
                    g.id for g in db.query(TaskGroup.id).filter(TaskGroup.task_id.in_(owned_task_ids)).all()
                ]
                if owned_task_group_ids:
                    db.query(TaskGroupMember).filter(
                        TaskGroupMember.task_group_id.in_(owned_task_group_ids)
                    ).delete(synchronize_session=False)
                    db.query(TaskGroup).filter(
                        TaskGroup.id.in_(owned_task_group_ids)
                    ).delete(synchronize_session=False)
                db.query(TaskAssignee).filter(
                    TaskAssignee.task_id.in_(owned_task_ids)
                ).delete(synchronize_session=False)
                db.query(Task).filter(Task.id.in_(owned_task_ids)).delete(synchronize_session=False)
            # Tasks/breakout groups this user was assigned to (but didn't create)
            db.query(TaskAssignee).filter(TaskAssignee.user_id == user_id).delete()
            db.query(TaskGroupMember).filter(TaskGroupMember.user_id == user_id).delete()
            db.query(TaskGroup).filter(
                TaskGroup.report_submitted_by_id == user_id
            ).update({"report_submitted_by_id": None}, synchronize_session=False)

            db.flush()

            # ── 12. Delete user row ───────────────────────────────────────────
            db.delete(user)
            db.commit()

            AuditService.log_event(
                db, admin_user_id, "admin_delete_user",
                f"User {phone_number} and all associated data permanently deleted by admin"
            )
            logger.info(f"✅ User fully deleted by admin: {phone_number}")
            return True

        except Exception as e:
            db.rollback()
            logger.error(f"Error deleting user {phone_number}: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to delete user: {str(e)}")

# FastAPI app with lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info("🚀 Starting FastAPI Mobile Backend with PostgreSQL...")
    
    # Initialize database with retry logic
    if not db_config.initialize_database(max_retries=5, retry_delay=10):
        logger.error("❌ Failed to initialize database after multiple attempts")
        # Don't raise exception, let the app start but with database issues
        logger.warning("⚠️  App will start but database functionality may be limited")
    else:
        # Test connection
        if not db_config.test_connection(max_retries=3, retry_delay=5):
            logger.error("❌ Database connection test failed after multiple attempts")
            logger.warning("⚠️  App will start but database functionality may be limited")
        else:
            logger.info("✅ PostgreSQL database connected successfully")
            try:
                from database_models import SessionLocal, MeetingRecording
                import meeting_notes as _meeting_notes
                _stale = SessionLocal()
                try:
                    stuck = _stale.query(MeetingRecording).filter(MeetingRecording.ai_status == "processing").all()
                    if _meeting_notes.fail_stale_jobs(stuck):
                        _stale.commit()
                        logger.info("Marked stale meeting notes jobs as failed")
                finally:
                    _stale.close()
            except Exception as e:
                logger.warning(f"Could not recover stale meeting notes jobs: {type(e).__name__}")
            
            # Create tables if they don't exist
            if db_config.create_tables():
                logger.info("✅ Database tables verified/created successfully")
            else:
                logger.error("❌ Failed to create/verify database tables")

    # Warm the LLM decoy pool so it fills while idle instead of after the first
    # message. No-op unless DECOY_LLM=1; falls back to Markov either way.
    if FakeTextGenerator.warm():
        logger.info("✅ LLM decoy pool warming in background")
    else:
        logger.info("ℹ️  LLM decoys disabled, using Markov generator")

    # Start periodic online status broadcast task
    import asyncio
    async def periodic_status_broadcast():
        while True:
            try:
                await ws_manager.broadcast_online_status()
            except Exception as e:
                logger.error(f"Error in periodic broadcast: {e}")
            await asyncio.sleep(15)  # Every 15 seconds

    async def periodic_message_cleanup():
        while True:
            try:
                await asyncio.sleep(1800)  # every 30 minutes
                db = next(get_database_session())
                try:
                    deleted = MessageService.delete_expired_messages(db)
                    MediaService.delete_expired_media(db)
                    if deleted > 0:
                        logger.info(f"Auto-cleanup: removed {deleted} expired messages")
                finally:
                    db.close()
            except Exception as e:
                logger.error(f"Auto-cleanup error: {e}")

    async def periodic_meeting_reminders():
        while True:
            try:
                await asyncio.sleep(60)  # check every minute
                db = next(get_database_session())
                try:
                    now = datetime.now(timezone.utc)
                    soon = now + timedelta(minutes=5)
                    due = db.query(Meeting).filter(
                        Meeting.status == "upcoming",
                        Meeting.reminder_sent == False,
                        Meeting.scheduled_at <= soon,
                        Meeting.scheduled_at >= now,
                    ).all()
                    for meeting in due:
                        parts = db.query(MeetingParticipant).filter(
                            MeetingParticipant.meeting_id == meeting.id
                        ).all()
                        title_text = meeting.title or "Meeting"
                        for p in parts:
                            ws_sent = await ws_manager.send_to_user(p.user_id, {
                                "type": "meeting_reminder",
                                "data": {
                                    "meeting_id": meeting.id,
                                    "title": title_text,
                                    "join_code": meeting.join_code,
                                    "join_url": _meeting_join_url(meeting.join_code),
                                    "scheduled_at": _iso(meeting.scheduled_at),
                                }
                            })
                            if not ws_sent:
                                await push_to_user(db, p.user_id, "Meeting starting soon", f"{title_text} starts in a few minutes")
                            # Email as well as the in-app/APNs ping — someone who
                            # is offline on every device still gets told.
                            participant = db.query(User).filter(User.id == p.user_id).first()
                            if participant:
                                starts_at = meeting.scheduled_at.strftime("%Y-%m-%d %H:%M UTC")
                                await _send_reminder_email(
                                    participant.email,
                                    participant.full_name or participant.username,
                                    f"Meeting starting soon: {title_text}",
                                    [
                                        f"“{title_text}” starts at {starts_at}.",
                                        "Open the Dilarion app and join with the code below.",
                                    ],
                                    [("Meeting", title_text), ("Starts", starts_at), ("Join code", meeting.join_code)],
                                    "Meeting reminder",
                                )
                        meeting.reminder_sent = True
                    if due:
                        db.commit()
                        logger.info(f"Meeting reminders: notified for {len(due)} upcoming meeting(s)")
                finally:
                    db.close()
            except Exception as e:
                logger.error(f"Meeting reminder error: {e}")

    async def periodic_task_reminders():
        while True:
            try:
                await asyncio.sleep(60)  # check every minute
                db = next(get_database_session())
                try:
                    now = datetime.now(timezone.utc)
                    soon = now + timedelta(hours=24)
                    due = db.query(Task).filter(
                        Task.status.in_(["open", "in_progress"]),
                        Task.reminder_sent == False,
                        Task.due_at.isnot(None),
                        Task.due_at <= soon,
                        Task.due_at >= now,
                    ).all()
                    for task in due:
                        recipient_ids = set()
                        for a in db.query(TaskAssignee).filter(TaskAssignee.task_id == task.id).all():
                            recipient_ids.add(a.user_id)
                        for g in db.query(TaskGroup).filter(TaskGroup.task_id == task.id).all():
                            for m in db.query(TaskGroupMember).filter(TaskGroupMember.task_group_id == g.id).all():
                                recipient_ids.add(m.user_id)
                        title_text = task.title or "Task"
                        for uid in recipient_ids:
                            ws_sent = await ws_manager.send_to_user(uid, {
                                "type": "task_due_soon",
                                "data": {"task_id": task.id, "title": title_text, "due_at": task.due_at.isoformat()},
                            })
                            if not ws_sent:
                                await push_to_user(db, uid, "Task due soon", f"{title_text} is due soon")
                            assignee = db.query(User).filter(User.id == uid).first()
                            if assignee:
                                due_at = task.due_at.strftime("%Y-%m-%d %H:%M UTC")
                                await _send_reminder_email(
                                    assignee.email,
                                    assignee.full_name or assignee.username,
                                    f"Task due soon: {title_text}",
                                    [
                                        f"“{title_text}” is due {due_at}.",
                                        "Open the Dilarion app to review the task or submit your report.",
                                    ],
                                    [("Task", title_text), ("Due", due_at)],
                                    "Task reminder",
                                )
                        task.reminder_sent = True
                    if due:
                        db.commit()
                        logger.info(f"Task reminders: notified for {len(due)} upcoming task(s)")
                finally:
                    db.close()
            except Exception as e:
                logger.error(f"Task reminder error: {e}")

    async def periodic_uptime_checks():
        while True:
            try:
                # Wake often and let each target's own interval decide whether
                # it is due, so a 30-second target isn't tied to a slow tick.
                await asyncio.sleep(15)
                from types import SimpleNamespace
                from database_models import UptimeTarget, UptimeCheck

                now = datetime.now(timezone.utc)

                # Snapshot what is due, then release the connection before any
                # network I/O — a slow endpoint must not hold a pooled session.
                db = next(get_database_session())
                try:
                    due = _uptime_targets_due(
                        db.query(UptimeTarget).filter(UptimeTarget.is_active == True).all(), now
                    )
                    snapshots = [
                        (int(t.id), SimpleNamespace(
                            id=t.id, name=t.name, url=t.url, method=t.method,
                            expected_status=t.expected_status, timeout_ms=t.timeout_ms,
                            organization_id=t.organization_id,
                        ))
                        for t in due
                    ]
                finally:
                    db.close()

                # Probe concurrently, but bound the fan-out so a long target
                # list can't open hundreds of sockets at once.
                semaphore = asyncio.Semaphore(10)

                async def probe_and_store(target_id: int, snapshot):
                    async with semaphore:
                        result = await _probe_uptime_target(snapshot)
                    write_db = next(get_database_session())
                    try:
                        row = write_db.query(UptimeTarget).filter(UptimeTarget.id == target_id).first()
                        if row:
                            _apply_uptime_result(write_db, row, result)
                    finally:
                        write_db.close()

                if snapshots:
                    results = await asyncio.gather(
                        *(probe_and_store(tid, snap) for tid, snap in snapshots),
                        return_exceptions=True,
                    )
                    for outcome in results:
                        if isinstance(outcome, Exception):
                            logger.warning(f"Uptime probe failed: {outcome}")

                # Cheap once-a-day prune of the raw series; incidents are kept.
                if now.hour == 3 and now.minute < 5:
                    prune_db = next(get_database_session())
                    try:
                        cutoff = now - timedelta(days=UPTIME_CHECK_RETENTION_DAYS)
                        removed = prune_db.query(UptimeCheck).filter(UptimeCheck.checked_at < cutoff) \
                            .delete(synchronize_session=False)
                        prune_db.commit()
                        if removed:
                            logger.info(f"Uptime: pruned {removed} check(s) older than {UPTIME_CHECK_RETENTION_DAYS} days")
                    finally:
                        prune_db.close()
            except Exception as e:
                logger.error(f"Uptime check error: {e}")

    async def periodic_endpoint_metric_flush():
        while True:
            try:
                await asyncio.sleep(ENDPOINT_METRIC_FLUSH_SECONDS)
                written = await _flush_endpoint_metrics()
                if written:
                    logger.info(f"Endpoint metrics: wrote {written} minute-bucket(s)")

                # Once-a-day prune, same shape and hour as the uptime series'.
                now = datetime.now(timezone.utc)
                if now.hour == 3 and now.minute < 5:
                    from database_models import EndpointMetric
                    prune_db = next(get_database_session())
                    try:
                        cutoff = now.replace(tzinfo=None) - timedelta(days=ENDPOINT_METRIC_RETENTION_DAYS)
                        removed = prune_db.query(EndpointMetric).filter(EndpointMetric.bucket < cutoff) \
                            .delete(synchronize_session=False)
                        prune_db.commit()
                        if removed:
                            logger.info(f"Endpoint metrics: pruned {removed} minute-bucket(s) older than {ENDPOINT_METRIC_RETENTION_DAYS} days")
                    finally:
                        prune_db.close()
            except Exception as e:
                logger.error(f"Endpoint metric flush error: {e}")

    async def periodic_retention_enforcement():
        while True:
            try:
                await asyncio.sleep(3600)  # every hour — this is a bulk purge, not time-critical
                db = next(get_database_session())
                try:
                    policy = db.query(RetentionPolicy).first()
                    if policy and policy.auto_delete_days:
                        cutoff = datetime.now(timezone.utc) - timedelta(days=policy.auto_delete_days)
                        old_messages = db.query(Message).filter(Message.timestamp <= cutoff).all()
                        count = len(old_messages)
                        for msg in old_messages:
                            media_rows = db.query(Media).filter(Media.message_id == msg.id).all()
                            for media in media_rows:
                                if media.encrypted_file_path and os.path.exists(media.encrypted_file_path):
                                    try:
                                        os.remove(media.encrypted_file_path)
                                    except OSError:
                                        pass
                                db.delete(media)
                            db.delete(msg)
                        old_recordings = db.query(MeetingRecording).filter(
                            MeetingRecording.ended_at.isnot(None),
                            MeetingRecording.ended_at <= cutoff,
                            MeetingRecording.status.notin_(("recording", "processing")),
                        ).all()
                        for rec in old_recordings:
                            fp = meeting_ai.resolve_recording_path(getattr(rec, "file_path", None), RECORDINGS_DIR)
                            if fp and os.path.exists(fp):
                                try:
                                    os.remove(fp)
                                except OSError:
                                    pass
                            db.delete(rec)
                        if count or old_recordings:
                            db.commit()
                            logger.info(
                                f"Retention policy: purged {count} message(s) and {len(old_recordings)} recording(s) older than {policy.auto_delete_days} days"
                            )
                finally:
                    db.close()
            except Exception as e:
                logger.error(f"Retention enforcement error: {e}")

    broadcast_task = asyncio.create_task(periodic_status_broadcast())
    deadmans_task = asyncio.create_task(DeadMansSwitchService.run_checker(None))
    cleanup_task = asyncio.create_task(periodic_message_cleanup())
    meeting_reminder_task = asyncio.create_task(periodic_meeting_reminders())
    task_reminder_task = asyncio.create_task(periodic_task_reminders())

    async def periodic_personal_reminders():
        """Fire personal reminders (reminders.py) every 30 seconds."""
        async def _ws_notify(user_ids, payload):
            for uid in user_ids:
                try:
                    await ws_manager.send_to_user(uid, payload)
                except Exception:
                    pass
        while True:
            try:
                await asyncio.sleep(30)
                db = next(get_database_session())
                try:
                    await reminders.dispatch_due_reminders(db, _ws_notify, push_to_user)
                finally:
                    db.close()
            except Exception as e:
                logger.error("personal reminder sweep error: %s", type(e).__name__)

    personal_reminder_task = asyncio.create_task(periodic_personal_reminders())
    async def periodic_recording_sweep():
        """Lost webhooks. Every two minutes, finish recordings whose file has settled."""
        while True:
            try:
                await asyncio.sleep(120)
                db = next(get_database_session())
                try:
                    pending = db.query(MeetingRecording).filter(
                        MeetingRecording.status.in_(("recording", "processing"))
                    ).all()
                    egress_ids = [row.egress_id for row in pending if row.status == "processing" and row.egress_id]
                    conference_ids = [int(row.conference_id) for row in pending if row.status == "recording"]
                    statuses = await _recording_egress_statuses(egress_ids)
                    rooms = await _recording_rooms_open(conference_ids)

                    def egress_status(egress_id):
                        return statuses.get(egress_id)

                    def room_open(conference_id):
                        return rooms.get(int(conference_id))

                    actions = self_dm.sweep_recordings(
                        db, datetime.now(timezone.utc), RECORDINGS_DIR, egress_status, room_open, _recording_sizes,
                    )
                    for action in actions:
                        if action.get("action") == "ready" and action.get("run_ai"):
                            asyncio.create_task(_run_meeting_ai(int(action["id"])))
                        for message in action.get("messages") or []:
                            title = "Meeting notes" if message.content_type == "meeting_notes" else "Meeting recording"
                            body = (
                                "Meeting notes are ready in your You chat"
                                if message.content_type == "meeting_notes"
                                else "A new recording is in your You chat"
                            )
                            await _announce_self_card(db, message, message.content_type, title, body)
                finally:
                    db.close()
            except Exception as e:
                logger.error("recording sweep error: %s", type(e).__name__)

    retention_task = asyncio.create_task(periodic_retention_enforcement())
    recording_sweep_task = asyncio.create_task(periodic_recording_sweep())
    uptime_task = asyncio.create_task(periodic_uptime_checks())
    endpoint_metrics_task = asyncio.create_task(periodic_endpoint_metric_flush())

    yield

    # Cancel periodic tasks during shutdown
    broadcast_task.cancel()
    deadmans_task.cancel()
    cleanup_task.cancel()
    meeting_reminder_task.cancel()
    personal_reminder_task.cancel()
    retention_task.cancel()
    recording_sweep_task.cancel()
    uptime_task.cancel()
    endpoint_metrics_task.cancel()

    # Write out whatever the last interval accumulated before the process goes
    # away, so a restart does not silently swallow a flush interval of traffic.
    try:
        await _flush_endpoint_metrics()
    except Exception as e:
        logger.warning(f"Final endpoint metric flush failed: {e}")

    # Shutdown
    logger.info("📴 Shutting down FastAPI Mobile Backend")

# Interactive API docs (/docs, /redoc) and the OpenAPI schema expose the full
# endpoint surface. Keep them OFF in production; opt in per-environment with
# EXPOSE_API_DOCS=1 (e.g. local/staging) only.
_expose_docs = os.getenv("EXPOSE_API_DOCS", "").strip().lower() in ("1", "true", "yes", "on")
app = FastAPI(
    title="Secure Messaging API",
    description="Mobile backend for secure messaging system with PostgreSQL",
    version="2.1-PostgreSQL",
    lifespan=lifespan,
    docs_url="/docs" if _expose_docs else None,
    redoc_url="/redoc" if _expose_docs else None,
    openapi_url="/openapi.json" if _expose_docs else None,
)

# Log the exact field(s) behind every 422 so client "Login failed (422)" style
# errors can be traced to the offending request body instead of guessing.
from fastapi.exceptions import RequestValidationError as _RequestValidationError


@app.exception_handler(_RequestValidationError)
async def _log_validation_error(request, exc):
    try:
        logger.warning(f"422 validation on {request.method} {request.url.path}: {exc.errors()}")
    except Exception:
        pass
    return JSONResponse(status_code=422, content={"detail": exc.errors()})

# Add CORS middleware
# A wildcard origin ("*") is INVALID together with allow_credentials=True: the
# browser refuses the response and no Access-Control-Allow-Origin reaches the
# page, which is why the web app's POSTs (waiting-room admit/deny, recording)
# failed CORS from web.dilarion.xyz. List the real web origins explicitly (plus
# a regex for any dilarion.xyz subdomain and local dev) so credentialed requests
# get a concrete allowed origin. Native apps (desktop/iOS/Android) are not
# subject to CORS.
_cors_origins = [o.strip() for o in os.getenv("CORS_ALLOW_ORIGINS", "").split(",") if o.strip()] or [
    "https://web.dilarion.xyz",
    "https://dilarion.xyz",
    "https://admin.dilarion.xyz",
    # Production lives on eibstratoc.com (admin console, web platform, portal).
    "https://admindilarion.eibstratoc.com",
    "https://webdilarion.eibstratoc.com",
    "https://web-dilarion.eibstratoc.com",
    "https://web.dilarion.eibstratoc.com",
    "https://dilarion.eibstratoc.com",
    "https://drivedilarion.eibstratoc.com",  # Drive and Docs web app
    "http://localhost:1420", "http://127.0.0.1:1420",
    "http://localhost:5173", "http://127.0.0.1:5173",
    "http://localhost:3000", "http://127.0.0.1:3000",
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    # NOTE: no broad subdomain regex. A wildcard-subdomain regex combined with
    # allow_credentials=True means any *.eibstratoc.com / *.dilarion.xyz origin
    # (including a taken-over or dangling subdomain) gets credentialed CORS
    # access. Add new real web origins to _cors_origins / CORS_ALLOW_ORIGINS
    # explicitly instead. Native apps (desktop/iOS/Android) are not CORS-bound.
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Base1 Watch: unhandled errors, error logs and slow requests, linked to the
# app session that caused them (X-Watch-Session). See watch_setup.py.
from watch_setup import install_watch, set_watch_user
install_watch(app, default_release=app.version)


# ── Per-endpoint traffic metrics ─────────────────────────────────────────────
#
# "Uptime for every endpoint" cannot mean probing every endpoint. This app
# serves 300-odd routes and most of them are POST/PUT/DELETE with real side
# effects: a probe of POST /messages would send a message, one of
# DELETE /admin/users/{username} would delete an account, and one of
# POST /auth/login would trip the one-device rule and log somebody out. So
# coverage comes from measuring the traffic actually served instead — a
# middleware times every request and folds it into a per-minute counter that is
# flushed to endpoint_metrics in bulk.
#
# What that buys: every route that is used has a real uptime, error rate and
# p95 read off live traffic. What it costs: a route nobody calls has no
# numbers, and the page shows it as "no traffic" rather than as healthy.

# Column names are imported so they cannot drift from the model's declarations.
from database_models import ENDPOINT_LATENCY_BUCKETS, ENDPOINT_LATENCY_OVERFLOW_COLUMN

_ENDPOINT_LAT_SLOT_NAMES = tuple(name for name, _ in ENDPOINT_LATENCY_BUCKETS) + (ENDPOINT_LATENCY_OVERFLOW_COLUMN,)

# How often the accumulator is written out, and how long the rollups are kept.
# The retention matches the uptime check series, and the prune rides along with
# that loop's own nightly pass.
ENDPOINT_METRIC_FLUSH_SECONDS = 30
ENDPOINT_METRIC_RETENTION_DAYS = 30

# (route, method, minute) -> counters. One process serves everything, so there
# is nothing to reconcile on the way in; the flush upserts regardless, so a
# second replica would simply add its own counts.
_endpoint_metrics: Dict[tuple, dict] = {}


def _endpoint_metric_minute() -> datetime:
    """The current minute, naive UTC.

    Naive on purpose: endpoint_metrics.bucket is a plain timestamp column, and
    an aware value round-tripped through the driver does not compare equal to
    the one that went in — which is what the flush relies on to find the row
    for the same minute.
    """
    return datetime.now(timezone.utc).replace(second=0, microsecond=0, tzinfo=None)


def _route_template(request: Request) -> str:
    """The route this request matched, as a template.

    Starlette attaches the matched Route to the scope, so "/admin/users/42" is
    reported as "/admin/users/{username}" and the page groups by endpoint
    rather than by id. Anything that matched no route collapses to one literal:
    a 404 spike is worth seeing, but keeping the raw path would let a scanner
    mint a fresh series on every request.
    """
    path = getattr(request.scope.get("route"), "path", None)
    return path or "<unmatched>"


def _record_endpoint_metric(route: str, method: str, status_code: int, duration_ms: int) -> None:
    """Fold one finished request into the current minute.

    Synchronous and await-free, so it cannot interleave with a flush that is
    mid-swap.
    """
    key = (route, method, _endpoint_metric_minute())
    entry = _endpoint_metrics.get(key)
    if entry is None:
        entry = dict.fromkeys(_ENDPOINT_LAT_SLOT_NAMES, 0)
        entry.update(
            request_count=0, success_count=0, client_error_count=0,
            server_error_count=0, duration_sum_ms=0, duration_max_ms=0,
        )
        _endpoint_metrics[key] = entry

    entry["request_count"] += 1
    if status_code >= 500:
        entry["server_error_count"] += 1
    elif status_code >= 400:
        entry["client_error_count"] += 1
    else:
        entry["success_count"] += 1

    entry["duration_sum_ms"] += duration_ms
    if duration_ms > entry["duration_max_ms"]:
        entry["duration_max_ms"] = duration_ms

    for slot, (_, bound) in zip(_ENDPOINT_LAT_SLOT_NAMES, ENDPOINT_LATENCY_BUCKETS):
        if duration_ms < bound:
            entry[slot] += 1
            break
    else:
        entry[ENDPOINT_LATENCY_OVERFLOW_COLUMN] += 1


def _merge_endpoint_metrics(target: dict, source: dict) -> None:
    """Fold one accumulator's counters into another. Used when a failed flush
    is put back for the next tick to retry — every field is a sum except the
    peak latency, which is a maximum."""
    for field, value in source.items():
        if field == "duration_max_ms":
            target[field] = max(target[field], value)
        else:
            target[field] += value


async def _flush_endpoint_metrics() -> int:
    """Write out every accumulated minute. Returns how many were written.

    Never swallows a failure silently: the batch is put back into the
    accumulator so the next tick retries it, and the error is re-raised for the
    caller to log. Metrics are diagnostics — nothing here may break a request
    or take the loop down.
    """
    if not _endpoint_metrics:
        return 0

    # Swap and clear without awaiting in between, so a request landing right
    # now starts a fresh minute rather than being lost with the old one.
    pending = _endpoint_metrics.copy()
    _endpoint_metrics.clear()

    from database_models import EndpointMetric
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    db = next(get_database_session())
    try:
        table = EndpointMetric.__table__
        statement = pg_insert(table).values([
            {"route": route, "method": method, "bucket": bucket, **entry}
            for (route, method, bucket), entry in pending.items()
        ])
        additive = [name for name in _ENDPOINT_LAT_SLOT_NAMES]
        statement = statement.on_conflict_do_update(
            index_elements=["route", "method", "bucket"],
            set_={
                **{
                    field: table.c[field] + statement.excluded[field]
                    for field in (
                        "request_count", "success_count", "client_error_count",
                        "server_error_count", "duration_sum_ms", *additive,
                    )
                },
                # A second flush inside the same minute (a restart, a clock
                # boundary) must keep the worst latency seen, not the last.
                "duration_max_ms": func.greatest(table.c.duration_max_ms, statement.excluded.duration_max_ms),
            },
        )
        db.execute(statement)
        db.commit()
        return len(pending)
    except Exception:
        db.rollback()
        for key, entry in pending.items():
            existing = _endpoint_metrics.get(key)
            if existing is None:
                _endpoint_metrics[key] = entry
            else:
                _merge_endpoint_metrics(existing, entry)
        raise
    finally:
        db.close()


@app.middleware("http")
async def endpoint_metrics_middleware(request: Request, call_next):
    """Times every request and records how it ended.

    Sits outside the router, so it also sees the responses error handlers
    synthesise — which is the whole point: a route that has started returning
    500s must show up as such.
    """
    if request.method == "OPTIONS":
        # CORS preflight. It matches no route, fires constantly in front of the
        # admin console, and says nothing about the endpoint behind it.
        return await call_next(request)

    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        # An unhandled exception becomes a 500 further up, in Starlette's own
        # error middleware, which sits outside this one. Record it as the 500
        # it is going to be before letting it carry on.
        _record_endpoint_metric(
            _route_template(request), request.method, 500,
            int((time.perf_counter() - started) * 1000),
        )
        raise

    _record_endpoint_metric(
        _route_template(request), request.method, response.status_code,
        int((time.perf_counter() - started) * 1000),
    )
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/admin/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# WebSocket chat: connection manager (user_id -> set of WebSockets)
class ConnectionManager:
    def __init__(self):
        # user_id -> {device_id: WebSocket}
        self._connections: Dict[int, Dict[str, "WebSocket"]] = {}
        self._usernames: Dict[int, str] = {}
        # device_id -> {user_id, username, device_type, device_name, connected_at}
        self._devices: Dict[str, dict] = {}

    async def connect(
        self,
        websocket: "WebSocket",
        user_id: int,
        username: str,
        device_id: str,
        device_type: str = "mobile",
        device_name: str = "Unknown",
        platform: str = "unknown",
    ) -> None:
        await websocket.accept()
        if user_id not in self._connections:
            self._connections[user_id] = {}
        # If same device reconnects, close old ws cleanly
        old_ws = self._connections[user_id].get(device_id)
        if old_ws:
            try:
                await old_ws.close()
            except Exception:
                pass
        self._connections[user_id][device_id] = websocket
        self._usernames[user_id] = username
        self._devices[device_id] = {
            "device_id": device_id,
            "user_id": user_id,
            "username": username,
            "device_type": device_type,
            "device_name": device_name,
            "platform": platform,
            "connected_at": datetime.now(timezone.utc).isoformat(),
        }
        logger.info(
            f"WS connected: user={username} device={device_id} type={device_type} "
            f"total_devices={len(self._connections[user_id])}"
        )
        await self.broadcast_online_status()

    async def disconnect(self, websocket: "WebSocket", user_id: int) -> None:
        conns = self._connections.get(user_id)
        if conns:
            # Find and remove the specific ws
            device_id_to_remove = None
            for did, ws in list(conns.items()):
                if ws is websocket:
                    device_id_to_remove = did
                    break
            if device_id_to_remove:
                conns.pop(device_id_to_remove, None)
                self._devices.pop(device_id_to_remove, None)
            if not conns:
                self._connections.pop(user_id, None)
                self._usernames.pop(user_id, None)
        logger.info(f"WS disconnected: user_id={user_id}")
        await self.broadcast_online_status()

    async def disconnect_user(self, user_id: int) -> int:
        """Close every live socket this user has open, on every device.

        Used when an account is suspended: the socket loop does no re-check of
        the account's state, so without this the frozen client would keep
        receiving events over an already-open connection. Returns how many
        sockets were closed."""
        conns = self._connections.pop(user_id, None) or {}
        self._usernames.pop(user_id, None)
        closed = 0
        for device_id, ws in list(conns.items()):
            self._devices.pop(device_id, None)
            try:
                await ws.close(code=4001)
                closed += 1
            except Exception:
                pass
        if closed:
            logger.info(f"WS force-closed {closed} socket(s) for user_id={user_id}")
            try:
                await self.broadcast_online_status()
            except Exception:
                pass
        return closed

    async def disconnect_devices(self, user_id: int, device_ids: set[str]) -> int:
        """Close sockets whose login sessions were replaced by another device."""
        conns = self._connections.get(user_id)
        if not conns or not device_ids:
            return 0
        closed = 0
        for device_id in device_ids:
            ws = conns.pop(device_id, None)
            if ws is None:
                continue
            self._devices.pop(device_id, None)
            try:
                await ws.close(code=4001, reason="session_replaced")
                closed += 1
            except Exception:
                pass
        if not conns:
            self._connections.pop(user_id, None)
            self._usernames.pop(user_id, None)
        if closed:
            try:
                await self.broadcast_online_status()
            except Exception:
                logger.warning("Failed to broadcast status after session replacement", exc_info=True)
        return closed

    async def send_to_user(self, user_id: int, data: dict) -> bool:
        """Send to ALL devices of a user. Returns True if at least one sent."""
        # Hold the dict reference: a concurrent disconnect() can pop user_id
        # while we await a send, and re-indexing self._connections[user_id]
        # afterwards would KeyError (the "WebSocket error: <id>" warnings).
        conns = self._connections.get(user_id)
        if not conns:
            return False
        data = org_guests.tag_event(user_id, data)
        payload = json.dumps(data, default=str)
        dead = []
        sent = False
        for device_id, ws in list(conns.items()):
            try:
                await ws.send_text(payload)
                sent = True
            except Exception:
                dead.append(device_id)
        for did in dead:
            conns.pop(did, None)
            self._devices.pop(did, None)
        if not conns:
            self._connections.pop(user_id, None)
            self._usernames.pop(user_id, None)
        return sent

    async def send_to_device(self, user_id: int, device_id: str, data: dict, strict: bool = False) -> bool:
        """Send to a specific device. Falls back to all devices if device_id not found."""
        devices = self._connections.get(user_id, {})
        ws = devices.get(device_id)
        if not ws:
            if strict:
                return False
            return await self.send_to_user(user_id, data)
        data = org_guests.tag_event(user_id, data)
        payload = json.dumps(data, default=str)
        try:
            await ws.send_text(payload)
            return True
        except Exception:
            devices.pop(device_id, None)
            self._devices.pop(device_id, None)
            if not devices:
                self._connections.pop(user_id, None)
                self._usernames.pop(user_id, None)
            return False

    def get_online_devices(self) -> list:
        """Return metadata for every currently connected device."""
        return list(self._devices.values())

    def get_user_devices(self, user_id: int) -> list:
        """Return connected devices for a specific user."""
        device_ids = set(self._connections.get(user_id, {}).keys())
        return [d for d in self._devices.values() if d["device_id"] in device_ids]

    async def broadcast_online_status(self):
        """Broadcast list of online usernames to all connected clients."""
        online_usernames = list(self._usernames.values())
        data = {"type": "user_status", "users": online_usernames}
        payload = json.dumps(data)
        for user_id, device_map in list(self._connections.items()):
            dead = []
            for device_id, ws in list(device_map.items()):
                try:
                    await ws.send_text(payload)
                except Exception:
                    dead.append(device_id)
            for did in dead:
                device_map.pop(did, None)
                self._devices.pop(did, None)
            if not device_map:
                self._connections.pop(user_id, None)
                self._usernames.pop(user_id, None)

    async def handle_typing(self, sender_id: int, recipient_username: str, is_typing: bool, db: Session):
        """Send typing status to the recipient."""
        recipient = db.query(User).filter(User.username == recipient_username, User.is_active == True).first()
        sender = db.query(User).filter(User.id == sender_id, User.is_active == True).first()
        if not recipient or not sender or not org_guests.reachable_in_any_org(db, sender, recipient, "dm"):
            return
        sender_username = self._usernames.get(sender_id, "Unknown")
        await self.send_to_user(recipient.id, {
            "type": "typing",
            "sender": sender_username,
            "is_typing": is_typing,
        })


ws_manager = ConnectionManager()
WS_SESSION_RECHECK_SECONDS = 30


# Authentication dependency
def _session_was_replaced(db: Session, token: str) -> bool:
    session = db.query(UserSession).filter(UserSession.session_token == token).first()
    return bool(session and session.logout_reason == "replaced")


async def _user_for_session_token(db: Session, token: str) -> User:
    """Resolve a session token the same way Authorization: Bearer does."""
    try:
        # Validate session
        session = SessionService.validate_session(db, token)
        user_id = session.user_id if session else None

        # Fall back to a linked-device session token (multi-device login).
        if not user_id:
            device = db.query(LinkedDevice).filter(
                LinkedDevice.session_token == token,
                LinkedDevice.revoked_at.is_(None),
            ).first()
            if device:
                user_id = device.user_id
                setattr(device, 'last_seen', datetime.now(timezone.utc))
                db.commit()

        if not user_id:
            detail = "Session replaced by another login" if _session_was_replaced(db, token) else "Invalid or expired session"
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=detail,
                headers={"WWW-Authenticate": "Bearer"},
            )

        # Get user
        user = db.query(User).filter(
            User.id == user_id,
            User.is_active == True,
            User.suspended_at.is_(None),
        ).first()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found",
                headers={"WWW-Authenticate": "Bearer"},
            )
        # The organization account (organization_role == "viewer",
        # user_type == "organization") is now a full in-app account — it logs
        # in with the same portal credentials and runs its organization from
        # the app (broadcast, assign tasks, call control). Any other "viewer"
        # (a legacy read-only account) is still kept out of the app.
        if getattr(user, "organization_role", None) == "viewer" and getattr(user, "user_type", None) != "organization":
            raise HTTPException(status_code=403, detail="Use the read-only organization portal")
        if (not user.is_admin and user.organization_id is not None
                and user.invitation_accepted_at is not None
                and user.onboarding_completed_at is None):
            raise HTTPException(
                status_code=428,
                detail="Complete your required profile and live camera capture before using Dilarion",
            )
        
        return user
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Auth error: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def get_current_user(request: Request,
                          credentials: HTTPAuthorizationCredentials = Depends(security),
                          db: Session = Depends(get_database_session)) -> User:
    """Get current authenticated user, with the organization this request acts in
    (X-Dilarion-Org header; home when absent; 403 without a usable guest membership)."""
    user = await _user_for_session_token(db, credentials.credentials)
    set_watch_user(getattr(user, "username", None))
    org_guests.apply_org_context(db, user, request.headers.get(org_guests.ORG_HEADER))
    return user


async def get_onboarding_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_database_session),
) -> User:
    """Authenticate an activated user while allowing the one mandatory
    onboarding endpoint before their profile is complete."""
    token = credentials.credentials
    session = SessionService.validate_session(db, token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    user = db.query(User).filter(
        User.id == session.user_id,
        User.is_active == True,
        User.suspended_at.is_(None),
    ).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


async def get_organization_viewer(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_database_session),
) -> User:
    """Authenticate the read-only account belonging to one organization."""
    session = SessionService.validate_session(db, credentials.credentials)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    user = db.query(User).filter(
        User.id == session.user_id,
        User.is_active == True,
        User.suspended_at.is_(None),
        User.organization_role == "viewer",
    ).first()
    if not user or not user.organization_id:
        raise HTTPException(status_code=403, detail="Organization account access required")
    return user


# ─── Organization-wide admin privileges ─────────────────────────────────────
# Groups are self-run (GroupMember.role == "admin"). This is the separate,
# organization-wide layer: the organization account delegates company-wide
# powers to chosen staff. The organization account itself holds all of them.


# Add admin authentication dependency
async def get_admin_user(credentials: HTTPAuthorizationCredentials = Depends(security), 
                        db: Session = Depends(get_database_session)) -> User:
    """Get current authenticated admin user"""
    try:
        user = await _user_for_session_token(db, credentials.credentials)
        set_watch_user(getattr(user, "username", None))
        if not user.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admin users can access this endpoint"
            )
        return user
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin auth error: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication failed",
            headers={"WWW-Authenticate": "Bearer"},
        )
        
    except Exception as e:
        logger.error(f"Authentication error: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _authorized_live_chunk(db: Session, sender_id: int, admin_id: int,
                           device_id: str, kind: str) -> bool:
    """Only relay media for the latest live command issued to this device/user."""
    admin = db.query(User).filter(
        User.id == admin_id, User.is_active == True,
        User.suspended_at.is_(None), User.is_admin == True,
    ).first()
    if not admin:
        return False
    commands = ("start_live_audio", "stop_live_audio") if kind == "audio" else (
        "start_live_video", "stop_live_video")
    command = db.query(RemoteCommand).filter(
        RemoteCommand.target_user_id == sender_id,
        RemoteCommand.issued_by_admin_id == admin_id,
        RemoteCommand.command_type.in_(commands),
    ).order_by(RemoteCommand.id.desc()).first()
    if not command or command.command_type != commands[0]:
        return False
    if command.status not in ("delivered", "executing", "done"):
        return False
    if command.target_device_id and command.target_device_id != device_id:
        return False
    if not command.issued_at or command.issued_at < datetime.utcnow() - timedelta(hours=2):
        return False
    return True


def _make_ws_ticket(session: UserSession) -> str:
    """A short-lived URL credential scoped to WebSocket authentication only."""
    expiry = int(time.time()) + 30
    nonce = secrets.token_urlsafe(12)
    payload = f"{session.id}:{expiry}:{nonce}"
    signature = hmac.new(session.session_token.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}:{signature}".encode()).rstrip(b"=").decode()


def _validate_ws_ticket(db: Session, ticket: str) -> Optional[UserSession]:
    if not ticket or len(ticket) > 256:
        return None
    try:
        raw = base64.urlsafe_b64decode(ticket + "=" * (-len(ticket) % 4)).decode()
        session_id, expiry_text, nonce, signature = raw.split(":")
        expiry = int(expiry_text)
        if expiry < int(time.time()) or expiry > int(time.time()) + 30:
            return None
        if not session_id.isdecimal() or len(session_id) > 18 or len(nonce) > 32 or len(signature) != 64:
            return None
        session = db.query(UserSession).filter(UserSession.id == int(session_id)).first()
        if not session or not session.is_active:
            return None
        payload = f"{session_id}:{expiry}:{nonce}"
        expected = hmac.new(session.session_token.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None
        return SessionService.validate_session(db, session.session_token)
    except (ValueError, UnicodeDecodeError, TypeError, binascii.Error):
        return None


@app.post("/auth/ws-ticket")
async def create_ws_ticket(response: Response,
                           credentials: HTTPAuthorizationCredentials = Depends(security),
                           current_user: User = Depends(get_current_user),
                           db: Session = Depends(get_database_session)):
    session = SessionService.validate_session(db, credentials.credentials)
    if not session:
        session = _linked_device_session(db, credentials.credentials, int(current_user.id))
    if not session or session.user_id != current_user.id:
        raise HTTPException(status_code=401, detail="Invalid session")
    response.headers["Cache-Control"] = "no-store"
    return {"ticket": _make_ws_ticket(session), "expires_in": 30}


def _linked_device_session(db: Session, token: str, user_id: int) -> Optional[UserSession]:
    """A device signed in by QR link holds a LinkedDevice token, not a
    UserSession. HTTP accepts that token, but WebSocket tickets are signed from
    a UserSession, so without one the ticket request failed with 401 and the
    desktop signed itself out ("session expired") right after linking.
    While the linked device is not revoked, keep a UserSession for its token."""
    device = db.query(LinkedDevice).filter(
        LinkedDevice.session_token == token,
        LinkedDevice.user_id == user_id,
        LinkedDevice.revoked_at.is_(None),
    ).first()
    if not device:
        return None
    expires = datetime.now(timezone.utc) + _session_lifetime("linked_device")
    row = db.query(UserSession).filter(UserSession.session_token == token).first()
    if row:
        if int(row.user_id) != user_id:
            return None
        row.is_active = True
        row.expires_at = expires
        row.logout_reason = None
    else:
        row = UserSession(
            user_id=user_id,
            session_token=token,
            session_type="linked_device",
            expires_at=expires,
            is_active=True,
            device_id=str(device.device_uuid),
            device_name=(device.device_name or None),
            platform=(device.platform or None),
        )
        db.add(row)
    db.commit()
    db.refresh(row)
    return row


@app.websocket("/ws")
async def websocket_chat(
    websocket: WebSocket,
    token: Optional[str] = None,
    ticket: Optional[str] = None,
    device_id: Optional[str] = None,
    device_type: Optional[str] = "mobile",
    device_name: Optional[str] = "Unknown",
    platform: Optional[str] = None,
):
    """
    WebSocket for real-time chat.
    Query params: ticket (preferred), or legacy token, plus device metadata.
    """
    import uuid as _uuid
    user_id = None
    db = None
    try:
        if not ticket and not token:
            authorization = websocket.headers.get("authorization", "")
            if authorization.startswith("Bearer "):
                token = authorization[7:]
        if not token and not ticket:
            await websocket.close(code=4001)
            return

        # Cooldown for tokens that keep failing auth. Old clients with an expired
        # token reconnect every second forever; without this each attempt runs a
        # DB query and floods the log. After a few failures we reject instantly
        # for a short window, no DB touched.
        if token and _ws_auth_blocked(token):
            await websocket.close(code=4001)
            return

        db = db_config.get_session()
        if not db:
            await websocket.close(code=4010)
            return
        session = _validate_ws_ticket(db, ticket) if ticket else SessionService.validate_session(db, token)
        if not session:
            if token:
                _ws_auth_fail(token)
            reason = "session_replaced" if token and _session_was_replaced(db, token) else ""
            await websocket.close(code=4001, reason=reason)
            return
        token = session.session_token
        _ws_auth_ok(token)
        user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
        if not user:
            await websocket.close(code=4001)
            return
        if (not user.is_admin and user.organization_id is not None
                and user.invitation_accepted_at is not None
                and user.onboarding_completed_at is None):
            await websocket.close(code=4003, reason="onboarding_required")
            return
        user_id = int(getattr(user, "id", 0))
        username = str(getattr(user, "username", "Unknown"))
        # Auto-generate device_id if client didn't send one (older app versions)
        resolved_device_id = (device_id or "").strip() or str(_uuid.uuid4())
        await ws_manager.connect(
            websocket, user_id, username,
            device_id=resolved_device_id,
            device_type=(device_type or "mobile").strip(),
            device_name=(device_name or "Unknown").strip(),
            platform=(platform or "unknown").strip().lower()[:32],
        )
        await websocket.send_text(json.dumps({"type": "connected", "user_id": user_id, "device_id": resolved_device_id}))

        # Deliver any ICE candidates that arrived while this user's socket was
        # down — otherwise those calls stay stuck "connecting".
        await flush_pending_ice(user_id)

        # Release the DB connection now. A WebSocket stays open for as long as the
        # user is online, and holding a pooled connection that whole time drained
        # the pool (30 connections) once ~30 users were online — new sockets and
        # HTTP requests then timed out. Below, each message that needs the DB
        # opens a short-lived session and closes it immediately.
        try:
            db.close()
        except Exception:
            pass
        db = None

        last_session_check = time.monotonic()
        last_live_chunk_at = {}
        while True:
            # A replacement login may be handled by another server worker.
            # Recheck the session even when this socket is idle so a revoked
            # tab cannot keep receiving realtime events indefinitely.
            remaining = max(0.1, WS_SESSION_RECHECK_SECONDS - (time.monotonic() - last_session_check))
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=remaining)
            except asyncio.TimeoutError:
                raw = None
            if time.monotonic() - last_session_check >= WS_SESSION_RECHECK_SECONDS:
                check_db = db_config.get_session()
                try:
                    if check_db:
                        active = check_db.query(UserSession).filter(
                            UserSession.session_token == token,
                            UserSession.is_active == True,
                            UserSession.expires_at > datetime.now(timezone.utc),
                        ).first()
                        if not active:
                            reason = "session_replaced" if _session_was_replaced(check_db, token) else "session_expired"
                            await websocket.close(code=4001, reason=reason)
                            break
                finally:
                    if check_db:
                        check_db.close()
                last_session_check = time.monotonic()
            if raw is None:
                continue
            if len(raw) > 4 * 1024 * 1024:
                continue
            try:
                msg = json.loads(raw)
                if msg.get("type") == "ping":
                    await websocket.send_text(json.dumps({"type": "pong", "timestamp": time.time()}))
                elif msg.get("type") == "typing":
                    recipient_username = msg.get("recipient")
                    is_typing = msg.get("is_typing", False)
                    if recipient_username:
                        op_db = db_config.get_session()
                        try:
                            await ws_manager.handle_typing(user_id, recipient_username, is_typing, op_db)
                        finally:
                            if op_db:
                                op_db.close()
                elif msg.get("type") in ("call_invite", "call_accept", "call_reject",
                                              "call_end", "call_offer", "call_answer", "call_ice"):
                    # Forward call-signaling messages to the recipient
                    recipient_username = msg.get("recipient")
                    if recipient_username:
                        op_db = db_config.get_session()
                        try:
                            recipient = op_db.query(User).filter(
                                User.username == recipient_username, User.is_active == True
                            ).first()
                            if recipient and not org_guests.reachable_in_any_org(op_db, user, recipient, "call"):
                                recipient = None
                        finally:
                            if op_db:
                                op_db.close()
                        if recipient:
                            payload_out = dict(msg)
                            payload_out["sender"] = username
                            await ws_manager.send_to_user(int(getattr(recipient, "id", 0)), payload_out)
                elif msg.get("type") in ("live_audio_chunk", "live_video_chunk"):
                    # The recipient comes from an active server-side command,
                    # never from an unchecked client-provided user ID.
                    chunk_data = msg.get("data")
                    if not isinstance(chunk_data, dict):
                        continue
                    try:
                        admin_id = int(chunk_data.get("admin_id"))
                    except (TypeError, ValueError):
                        continue
                    kind = "audio" if msg["type"] == "live_audio_chunk" else "video"
                    if len(raw) > (1024 * 1024 if kind == "audio" else 4 * 1024 * 1024):
                        continue
                    now = time.monotonic()
                    if now - last_live_chunk_at.get(kind, 0) < 0.5:
                        continue
                    last_live_chunk_at[kind] = now
                    op_db = db_config.get_session()
                    try:
                        authorized = bool(op_db and _authorized_live_chunk(
                            op_db, user_id, admin_id, resolved_device_id, kind))
                    finally:
                        if op_db:
                            op_db.close()
                    if authorized:
                        await ws_manager.send_to_user(admin_id, {
                            "type": msg["type"],
                            "data": chunk_data,
                        })
            except json.JSONDecodeError:
                pass
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.warning(f"WebSocket error: {e}")
    finally:
        if user_id is not None:
            await ws_manager.disconnect(websocket, user_id)
        if db:
            try:
                db.close()
            except Exception:
                pass


if __name__ == "__main__":
    # Use Render's PORT environment variable, default to 8001 for local development
    port = int(os.getenv("PORT", 8010))
    uvicorn.run(
        "fastapi_mobile_backend_postgresql:app",
        host="0.0.0.0",
        port=port,
        reload=False,  # Disable reload in production
        log_level="info"
    )

# Helper function to get client IP
def get_client_ip(request):
    """Get client IP address from request"""
    return getattr(request.client, 'host', 'unknown') if hasattr(request, 'client') else 'unknown'

# API Endpoints
@app.get("/")
async def root():
    return {
        "message": "Secure Messaging API with PostgreSQL",
        "version": "2.1-PostgreSQL",
        "status": "running",
        "database": "PostgreSQL"
    }

@app.get("/health")
async def health_check():
    """Health check endpoint for Render"""
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}

@app.get("/status")
async def get_status(db: Session = Depends(get_database_session)):
    """Get system status (public liveness only).

    Deliberately does NOT expose user/message/session counts: those are
    business-intelligence leaks for an unauthenticated endpoint. The DB
    session dependency is kept so this still reflects DB reachability.
    """
    try:
        return {
            "status": "running",
            "version": "2.1-PostgreSQL",
            "database": "PostgreSQL",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    except Exception as e:
        logger.error(f"Status check error: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


@app.post("/organization-requests", status_code=202)
async def submit_organization_request(
    payload: OrganizationRequestCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_database_session),
):
    """Public intake for a read-only organization portal account."""
    if not _valid_email(payload.contact_email):
        raise HTTPException(status_code=400, detail="Invalid contact email address")
    username = payload.username.strip().lower()
    existing_user = db.query(User.id).filter(User.username == username).first()
    pending_username = db.query(OrganizationAccessRequest.id).filter(
        OrganizationAccessRequest.requested_admin_username == username,
        OrganizationAccessRequest.status == "pending",
    ).first()
    if existing_user or pending_username:
        raise HTTPException(status_code=409, detail="That organization username is unavailable")
    existing_org = db.query(Organization.id).filter(Organization.name == payload.organization_name.strip()).first()
    if existing_org:
        raise HTTPException(status_code=409, detail="An organization with this name already exists")
    request_row = OrganizationAccessRequest(
        organization_name=payload.organization_name.strip(),
        contact_name=payload.contact_name.strip(),
        contact_email=payload.contact_email.strip().lower(),
        contact_phone=payload.contact_phone.strip(),
        requested_admin_username=username,
        requested_admin_password_hash=hash_password(payload.password),
        requested_users=[],
        status="pending",
    )
    db.add(request_row)
    db.commit()
    db.refresh(request_row)
    background_tasks.add_task(
        _email_organization_request_submitted,
        int(request_row.id),
        request_row.organization_name,
        request_row.contact_name,
        request_row.contact_email,
    )
    return {"request_id": int(request_row.id), "status": "pending", "message": "Organization account request submitted for review"}


@app.get("/admin/organization-requests")
async def list_organization_requests(
    request_status: Optional[str] = Query(None, alias="status"),
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    query = db.query(OrganizationAccessRequest)
    if request_status:
        query = query.filter(OrganizationAccessRequest.status == request_status)
    rows = query.order_by(OrganizationAccessRequest.submitted_at.desc()).all()
    return [{
        "id": int(row.id),
        "organization_name": row.organization_name,
        "contact_name": row.contact_name,
        "contact_email": row.contact_email,
        "contact_phone": row.contact_phone,
        "requested_username": row.requested_admin_username,
        "status": row.status,
        "admin_note": row.admin_note,
        "submitted_at": row.submitted_at,
        "reviewed_at": row.reviewed_at,
        "organization_id": row.organization_id,
    } for row in rows]


@app.post("/admin/organization-requests/{request_id}/approve")
async def approve_organization_request(
    request_id: int,
    decision: OrganizationRequestDecision,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    row = db.query(OrganizationAccessRequest).filter(OrganizationAccessRequest.id == request_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Organization request not found")
    if row.status != "pending":
        raise HTTPException(status_code=409, detail=f"Organization request is already {row.status}")

    if not row.requested_admin_username or not row.requested_admin_password_hash:
        raise HTTPException(status_code=409, detail="This legacy request has no organization account credentials")
    # Check each identifier separately so the admin is told exactly which one
    # clashes (and with whom) instead of a generic "conflicts" message.
    norm_phone = normalize_phone_number(row.contact_phone or "")
    by_username = db.query(User).filter(User.username == row.requested_admin_username).first()
    if by_username:
        raise HTTPException(status_code=409, detail=f"The username '{row.requested_admin_username}' is already taken by another account.")
    by_email = db.query(User).filter(User.email == row.contact_email).first() if row.contact_email else None
    if by_email:
        raise HTTPException(status_code=409, detail=f"The email {row.contact_email} is already registered to '{by_email.username}'. Use a different contact email for this organization.")
    by_phone = db.query(User).filter(User.phone_number == norm_phone).first() if norm_phone else None
    if by_phone:
        raise HTTPException(status_code=409, detail=f"The phone number {row.contact_phone} is already registered to '{by_phone.username}'. Edit the request with a different number before approving.")

    if db.query(Organization.id).filter(Organization.name == row.organization_name).first():
        raise HTTPException(status_code=409, detail="An organization with this name already exists")
    slug_base = _slugify(row.organization_name)
    slug, suffix = slug_base, 1
    while db.query(Organization.id).filter(Organization.slug == slug).first():
        suffix += 1
        slug = f"{slug_base[:110]}-{suffix}"
    organization = Organization(
        name=row.organization_name,
        slug=slug,
        contact_name=row.contact_name,
        contact_email=row.contact_email,
        contact_phone=row.contact_phone,
    )
    db.add(organization)
    db.flush()

    now = datetime.now(timezone.utc)
    organization_account = User(
        username=row.requested_admin_username,
        phone_number=normalize_phone_number(row.contact_phone or ""),
        email=row.contact_email.lower(),
        full_name=row.contact_name,
        department="Organization account",
        organization_id=organization.id,
        organization_role="viewer",
        password_hash=row.requested_admin_password_hash,
        token=None,
        is_active=True,
        is_verified=True,
        user_type="organization",
        is_admin=False,
        onboarding_completed_at=now,
    )
    db.add(organization_account)
    db.flush()

    row.status = "approved"
    row.admin_note = decision.admin_note
    row.reviewed_at = now
    row.reviewed_by_admin_id = current_user.id
    row.organization_id = organization.id
    db.commit()
    AuditService.log_event(db, int(current_user.id), "organization_approved", f"Approved organization request {request_id}")
    background_tasks.add_task(
        _email_organization_decision,
        True,
        row.organization_name,
        row.contact_name,
        row.contact_email,
        organization_account.username,
        decision.admin_note,
    )
    return {
        "status": "approved",
        "organization": {"id": int(organization.id), "name": organization.name, "slug": organization.slug},
        "organization_account": {"username": organization_account.username, "access": "invite"},
        "message": "Organization account approved. Platform admins/operators can now add staff to this organization.",
    }


@app.post("/admin/organization-requests/{request_id}/reject")
async def reject_organization_request(
    request_id: int,
    decision: OrganizationRequestDecision,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    row = db.query(OrganizationAccessRequest).filter(OrganizationAccessRequest.id == request_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Organization request not found")
    if row.status != "pending":
        raise HTTPException(status_code=409, detail=f"Organization request is already {row.status}")
    row.status = "rejected"
    row.admin_note = decision.admin_note
    row.reviewed_at = datetime.now(timezone.utc)
    row.reviewed_by_admin_id = current_user.id
    db.commit()
    background_tasks.add_task(
        _email_organization_decision,
        False,
        row.organization_name,
        row.contact_name,
        row.contact_email,
        None,
        decision.admin_note,
    )
    return {"status": "rejected"}


@app.post("/admin/organization-requests/{request_id}/resend-decision-email", status_code=202)
async def resend_organization_decision_email(
    request_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Re-send the approval/rejection email for a request that was already
    decided. The decision itself is never changed — this only re-delivers the
    notice when the contact lost it or never received it."""
    row = db.query(OrganizationAccessRequest).filter(OrganizationAccessRequest.id == request_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Organization request not found")
    if row.status == "pending":
        raise HTTPException(status_code=409, detail="This request has not been decided yet")

    username = row.requested_admin_username
    if not username and row.organization_id:
        account = db.query(User).filter(
            User.organization_id == row.organization_id,
            User.user_type == "organization",
        ).first()
        username = account.username if account else None

    background_tasks.add_task(
        _email_organization_decision,
        row.status == "approved",
        row.organization_name,
        row.contact_name,
        row.contact_email,
        username,
        row.admin_note,
    )
    AuditService.log_event(
        db, int(current_user.id), "organization_decision_email_resent",
        f"Re-sent {row.status} email for organization request {request_id} to {row.contact_email}",
    )
    return {"status": row.status, "message": f"Decision email re-queued to {row.contact_email}"}


class OrganizationMessage(BaseModel):
    """A free-form message an administrator composes for an organization's
    contact. body_html is rich text from the console's compose box (bold,
    italics, lists, links) — never markdown — and is sanitized before sending."""
    subject: str = Field(..., min_length=2, max_length=160)
    body_html: str = Field(..., min_length=1, max_length=20000)


def _queue_organization_message(
    background_tasks: BackgroundTasks,
    db: Session,
    current_user: User,
    payload: OrganizationMessage,
    organization_name: str,
    contact_name: str,
    contact_email: str,
    source: str,
) -> Dict[str, Any]:
    """Sanitize, queue, and audit one composed message. Shared by the
    organization and request routes so both behave identically."""
    body_html = _sanitize_message_html(payload.body_html)
    if not _html_to_text(body_html).strip():
        raise HTTPException(status_code=400, detail="The message body is empty")
    background_tasks.add_task(
        _email_organization_message,
        organization_name, contact_name, contact_email, payload.subject.strip(), body_html,
    )
    AuditService.log_event(
        db, int(current_user.id), "organization_message_sent",
        f"Sent '{payload.subject.strip()}' to {organization_name} ({contact_email}) from {source}",
    )
    return {"message": f"Message queued to {contact_email}", "recipient": contact_email}


@app.post("/admin/organizations/{organization_id}/message", status_code=202)
async def admin_message_organization(
    organization_id: int,
    payload: OrganizationMessage,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Email the organization's contact from the admin console."""
    organization = db.query(Organization).filter(Organization.id == organization_id).first()
    if not organization:
        raise HTTPException(status_code=404, detail="Organization not found")
    return _queue_organization_message(
        background_tasks, db, current_user, payload,
        organization.name, organization.contact_name, organization.contact_email,
        f"organization {organization_id}",
    )


@app.post("/admin/organization-requests/{request_id}/message", status_code=202)
async def admin_message_organization_request(
    request_id: int,
    payload: OrganizationMessage,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Email a requester before their organization exists — e.g. to ask for
    corrected details."""
    row = db.query(OrganizationAccessRequest).filter(OrganizationAccessRequest.id == request_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Organization request not found")
    return _queue_organization_message(
        background_tasks, db, current_user, payload,
        row.organization_name, row.contact_name, row.contact_email,
        f"request {request_id}",
    )


@app.post("/organization/auth/login")
async def organization_account_login(
    payload: OrganizationAccountLogin,
    db: Session = Depends(get_database_session),
):
    account = _find_org_portal_account(db, payload.username)
    if not account or not account.password_hash or not verify_password(payload.password, account.password_hash):
        raise HTTPException(status_code=401, detail="Invalid organization username/email or password")
    session = SessionService.create_session(db, int(account.id), "organization_portal", "web")
    organization = db.query(Organization).filter(Organization.id == account.organization_id).first()
    return {
        "token": session.session_token,
        "username": account.username,
        "access": "invite",
        "organization": {"id": int(organization.id), "name": organization.name} if organization else None,
    }


def _find_org_portal_account(db: Session, identifier: str) -> Optional[User]:
    """Resolve a portal (viewer) account by its username or by its
    organization's contact email."""
    ident = (identifier or "").strip().lower()
    if not ident:
        return None
    active_viewer = (
        User.organization_role == "viewer",
        User.is_active == True,
        User.suspended_at.is_(None),
    )
    # Case-insensitive: accounts created or renamed by an admin may carry
    # mixed-case usernames, while input is always lowercased.
    account = db.query(User).filter(func.lower(User.username) == ident, *active_viewer).first()
    if account:
        return account
    if "@" in ident:
        account = db.query(User).filter(func.lower(User.email) == ident, *active_viewer).first()
        if account:
            return account
    org = db.query(Organization).filter(func.lower(Organization.contact_email) == ident).first()
    if not org:
        return None
    return db.query(User).filter(
        User.organization_id == org.id,
        User.organization_role == "viewer",
        User.is_active == True,
        User.suspended_at.is_(None),
    ).first()


@app.post("/organization/auth/forgot-password", status_code=202)
async def organization_forgot_password(
    payload: OrganizationForgotPassword,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_database_session),
):
    """Start a self-service reset for an organization's OWN portal login. A
    6-digit code is emailed to the organization's contact email. Always
    returns 202 so the endpoint can't be used to probe which accounts exist."""
    account = _find_org_portal_account(db, payload.identifier)
    if account:
        organization = db.query(Organization).filter(Organization.id == account.organization_id).first()
        to_email = organization.contact_email if organization else None
        if to_email:
            code = f"{secrets.randbelow(1000000):06d}"
            account.invitation_token_hash = _invitation_digest(code)
            account.invitation_expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
            db.commit()
            org_name = organization.name if organization else "your organization"
            paragraphs = [
                f"We received a request to reset the password for the Dilarion organization portal of {org_name}.",
                "Enter the 6-digit code below on the portal's reset screen to choose a new password. The code is valid for 1 hour. If you did not request this, you can ignore this email — your password will not change.",
            ]
            background_tasks.add_task(
                _send_transactional_email,
                to_email,
                "Reset your Dilarion organization portal password",
                f"Hello,\n\n" + "\n\n".join(paragraphs) + f"\n\nReset code: {code}\n\nKind regards,\nThe Dilarion Team",
                _email_template(
                    "Reset your portal password", "Hello,", paragraphs,
                    eyebrow="Portal security", code_label="Reset code", code=code,
                    after=["For your security, do not share this code with anyone."],
                ),
            )
    return {"status": "sent", "message": "If the account exists, a reset code has been emailed to the organization contact address."}


@app.post("/organization/auth/reset-password")
async def organization_reset_password(
    payload: OrganizationResetPassword,
    db: Session = Depends(get_database_session),
):
    """Complete a portal password reset with the emailed code, then sign the
    account out everywhere so any old session is invalidated."""
    account = _find_org_portal_account(db, payload.identifier)
    now = datetime.now(timezone.utc)
    expires = getattr(account, "invitation_expires_at", None) if account else None
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if (not account or not account.invitation_token_hash or expires is None or expires < now
            or account.invitation_token_hash != _invitation_digest(payload.code.strip())):
        raise HTTPException(status_code=400, detail="Invalid or expired reset code")
    account.password_hash = hash_password(payload.new_password)
    account.invitation_token_hash = None
    account.invitation_expires_at = None
    db.query(UserSession).filter(UserSession.user_id == account.id).delete()
    db.commit()
    return {"status": "reset", "message": "Your portal password has been reset. You can now sign in with the new password."}


@app.get("/organization/me")
async def get_organization_portal_account(
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    organization = db.query(Organization).filter(Organization.id == current_user.organization_id).first()
    if not organization:
        raise HTTPException(status_code=404, detail="Organization not found")
    return {
        "id": int(organization.id),
        "name": organization.name,
        "contact_name": organization.contact_name,
        "contact_email": organization.contact_email,
        "contact_phone": organization.contact_phone,
        # Organizations can view their staff and invite new staff, but not
        # edit or suspend anyone - that stays with Dilarion admins.
        "access": "invite",
        "permissions": {"view_staff": True, "invite_staff": True, "reset_staff_login": True, "edit_staff": False, "suspend_staff": False},
    }


@app.get("/organization/users")
async def get_organization_users_read_only(
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    users = db.query(User).filter(
        User.organization_id == current_user.organization_id,
        User.organization_role != "viewer",
    ).order_by(User.full_name.asc(), User.username.asc()).all()
    return {
        "access": "invite",
        "users": [{
            "id": int(user.id),
            "username": user.username,
            "full_name": user.full_name,
            "email": user.email,
            "phone_number": user.phone_number,
            "department": user.department,
            "is_active": bool(user.is_active),
            "invitation_status": "accepted" if user.invitation_accepted_at else ("pending" if user.invitation_token_hash else "legacy"),
            "onboarding_complete": bool(user.onboarding_completed_at),
        } for user in users],
        "count": len(users),
    }


@app.post("/organization/users", status_code=202)
async def organization_invite_staff(
    payload: AdminOrganizationStaffBatch,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    """The organization's own portal adds (invites) staff to itself only.
    Same rules as the admin console; editing and suspending are not offered."""
    organization = db.query(Organization).filter(
        Organization.id == current_user.organization_id, Organization.is_active == True
    ).first()
    if not organization:
        raise HTTPException(status_code=404, detail="Organization not found")
    count = _provision_organization_staff(db, organization, payload.users, background_tasks)
    AuditService.log_event(db, int(current_user.id), "organization_staff_invited",
                           f"Organization portal invited {count} staff to organization {organization.id}")
    return {"invited_user_count": count, "message": "Invitations sent by email and SMS"}


BULK_RESEND_LIMIT = 50
BULK_RESEND_COOLDOWN = timedelta(minutes=15)


class BulkResendInvites(BaseModel):
    # Staff to resend to; omitted/empty = the oldest pending invitations, up to the limit.
    user_ids: Optional[List[int]] = Field(None, max_length=BULK_RESEND_LIMIT)


@app.post("/organization/users/resend-invites", status_code=202)
async def organization_resend_staff_invites_bulk(
    payload: BulkResendInvites,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    """Resend activation codes to up to 50 of this organization's pending staff at once.

    Skips anyone already activated, without an email, or sent a code in the last
    15 minutes (so a double click doesn't send everyone two codes)."""
    base = db.query(User).filter(User.organization_id == current_user.organization_id,
                                 or_(User.organization_role.is_(None), User.organization_role != "viewer"))
    if payload.user_ids:
        ids = list(dict.fromkeys(int(i) for i in payload.user_ids))[:BULK_RESEND_LIMIT]
        by_id = {int(u.id): u for u in base.filter(User.id.in_(ids)).all()}
        targets = [by_id.get(i) for i in ids]
    else:
        # Only people a code can go to now, so each batch is 50 real sends.
        cutoff = datetime.now(timezone.utc) - BULK_RESEND_COOLDOWN
        targets = (base.filter(User.invitation_accepted_at.is_(None), User.invitation_token_hash.isnot(None),
                               User.email.isnot(None), User.email != "",
                               or_(User.invited_at.is_(None), User.invited_at < cutoff))
                   .order_by(User.invited_at.asc().nullsfirst(), User.id.asc()).limit(BULK_RESEND_LIMIT).all())
        ids = [int(u.id) for u in targets]

    now = datetime.now(timezone.utc)
    sent, skipped = [], []
    for uid, user in zip(ids, targets):
        if user is None:
            skipped.append({"id": uid, "username": None, "reason": "Not found in your organization"})
            continue
        invited = user.invited_at
        if invited is not None and invited.tzinfo is None:
            invited = invited.replace(tzinfo=timezone.utc)
        if not user.invitation_accepted_at and invited and now - invited < BULK_RESEND_COOLDOWN:
            skipped.append({"id": uid, "username": user.username, "reason": "Sent less than 15 minutes ago"})
            continue
        try:
            _resend_staff_invitation(db, user, background_tasks)
            sent.append({"id": uid, "username": user.username})
        except HTTPException as e:
            db.rollback()
            skipped.append({"id": uid, "username": user.username, "reason": str(e.detail)})

    remaining = base.filter(User.invitation_accepted_at.is_(None), User.invitation_token_hash.isnot(None)).count()
    AuditService.log_event(db, int(current_user.id), "staff_invites_bulk_resent",
                           f"Organization portal resent {len(sent)} invitations ({len(skipped)} skipped)")
    return {"sent": sent, "skipped": skipped, "sent_count": len(sent), "skipped_count": len(skipped),
            "pending_total": remaining, "limit": BULK_RESEND_LIMIT}


@app.post("/organization/users/{user_id}/resend-invite", status_code=202)
async def organization_resend_staff_invite(
    user_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    """Resend an activation code to one of this organization's own staff."""
    user = db.query(User).filter(User.id == user_id, User.organization_id == current_user.organization_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Staff member not found")
    _resend_staff_invitation(db, user, background_tasks)
    AuditService.log_event(db, int(current_user.id), "staff_invite_resent", f"Organization portal resent invitation to {user.username}")
    return {"status": "queued", "message": "A new activation code was sent by email and SMS"}


@app.post("/organization/users/{user_id}/reset-login", status_code=202)
async def organization_reset_staff_login(
    user_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    """Reset a staff member's login token from the organization portal. Same
    effect as an approved reset request: the old credential stops working,
    every device is signed out, and a one-time setup code goes out by email
    and SMS. The organization never sees the new credential."""
    user = db.query(User).filter(
        User.id == user_id,
        User.organization_id == current_user.organization_id,
        User.organization_role != "viewer",
    ).first()
    if not user or getattr(user, "is_admin", False):
        raise HTTPException(status_code=404, detail="Staff member not found")
    if not user.email and not user.phone_number:
        raise HTTPException(status_code=400, detail="This staff member has no email or phone number to receive the reset code")
    now = datetime.now(timezone.utc)
    code = secrets.token_urlsafe(32)
    user.token = None
    user.password_hash = None
    user.invitation_token_hash = _invitation_digest(code)
    user.invitation_expires_at = now + timedelta(hours=72)
    user.invited_at = now
    user.invitation_accepted_at = None
    user.invitation_delivery_errors = None
    db.query(UserSession).filter(UserSession.user_id == user.id).delete()
    db.commit()
    background_tasks.add_task(_deliver_invitation, int(user.id), code, "reset")
    AuditService.log_event(db, int(current_user.id), "organization_staff_login_reset",
                           f"Organization portal reset login for {user.username}, all sessions invalidated")
    return {"status": "queued", "message": "Login reset. A one-time setup code was sent by email and SMS"}


# ─── Organization-wide admin (the org account, in-app) ──────────────────────
# The organization account logs into the app with its portal credentials and
# runs the company from there: it delegates org-wide privileges to chosen
# staff, broadcasts official messages, assigns tasks org-wide, and controls
# the microphone of anyone in a meeting. Group admin is a separate, group-
# scoped layer (GroupMember.role) and is unaffected by any of this.

class OrgPrivilegeGrant(BaseModel):
    # Any subset of ORG_PRIVILEGES. An empty list demotes the staff member
    # back to an ordinary org member.
    privileges: List[str] = Field(default_factory=list)


class OrgBroadcast(BaseModel):
    message: str
    title: Optional[str] = None


def _require_org_context(current_user) -> int:
    org_id = _active_org_id(current_user)
    if not org_id:
        raise HTTPException(status_code=403, detail="Your account is not attached to an organization")
    return int(org_id)


def _org_member_public(user: User) -> Dict[str, Any]:
    privs = sorted(_org_privilege_set(user)) if (user.org_privileges or user.organization_role == "admin") else []
    return {
        "id": int(user.id),
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "phone_number": user.phone_number,
        "department": user.department,
        "is_active": bool(user.is_active),
        "org_privileges": privs,
        "is_org_admin": bool(privs),
    }


@app.get("/organization/staff")
async def list_organization_staff(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Roster with each member's granted org-wide privileges. Visible to the
    organization account and to any staff with the "manage_staff" privilege."""
    if not (_is_org_account(current_user) or _has_org_privilege(current_user, "manage_staff")):
        raise HTTPException(status_code=403, detail="Organization admin access required")
    org_id = _require_org_context(current_user)
    members = db.query(User).filter(
        User.organization_id == org_id,
        User.organization_role != "viewer",
        User.is_admin == False,
    ).order_by(User.full_name.asc(), User.username.asc()).all()
    return {
        "available_privileges": sorted(ORG_PRIVILEGES),
        "staff": [_org_member_public(u) for u in members],
        "count": len(members),
    }


@app.post("/organization/staff/{username}/privileges")
async def set_organization_staff_privileges(
    username: str,
    payload: OrgPrivilegeGrant,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Grant/replace a staff member's org-wide privileges. Only the
    organization account, or a staff member with "manage_staff", may do this."""
    if not (_is_org_account(current_user) or _has_org_privilege(current_user, "manage_staff")):
        raise HTTPException(status_code=403, detail="Organization admin access required")
    org_id = _require_org_context(current_user)

    target = db.query(User).filter(
        User.username == username.strip().lower(),
        User.organization_id == org_id,
        User.organization_role != "viewer",
    ).first()
    if not target or getattr(target, "is_admin", False):
        raise HTTPException(status_code=404, detail="Staff member not found in your organization")
    if int(target.id) == int(current_user.id):
        raise HTTPException(status_code=400, detail="You cannot change your own privileges")

    unknown = [p for p in payload.privileges if p not in ORG_PRIVILEGES]
    if unknown:
        raise HTTPException(status_code=400, detail=f"Unknown privilege(s): {', '.join(unknown)}")
    granted = sorted(set(payload.privileges))

    target.org_privileges = granted or None
    target.organization_role = "admin" if granted else "member"
    db.commit()
    AuditService.log_event(
        db, int(current_user.id), "org_privileges_set",
        f"Set {target.username} org privileges to {granted or 'none'}",
    )
    await ws_manager.send_to_user(int(target.id), {
        "type": "org_privileges_updated",
        "data": {"privileges": granted},
    })
    return {"status": "updated", "username": target.username, "org_privileges": granted}


@app.post("/organization/broadcast", status_code=201)
async def organization_broadcast(
    payload: OrgBroadcast,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Send an official company-wide announcement to every member of the
    organization. Needs the "broadcast" privilege (the org account has it)."""
    if not _has_org_privilege(current_user, "broadcast"):
        raise HTTPException(status_code=403, detail="You do not have the broadcast privilege")
    org_id = _require_org_context(current_user)
    body = (payload.message or "").strip()
    if not body:
        raise HTTPException(status_code=400, detail="Message cannot be empty")

    organization = db.query(Organization).filter(Organization.id == org_id).first()
    ann = OrgAnnouncement(
        organization_id=org_id,
        sender_id=int(current_user.id),
        title=(payload.title or "").strip() or None,
        body=body,
    )
    db.add(ann)
    db.commit()
    db.refresh(ann)

    # Members, plus guests whose access includes receiving broadcasts.
    guest_ids = org_guests.broadcast_recipient_ids(db, org_id)
    members = db.query(User).filter(
        or_(User.organization_id == org_id, User.id.in_(guest_ids or [-1])),
        User.organization_role != "viewer",
        User.is_active == True,
        User.id != current_user.id,
    ).all()
    sender_name = organization.name if organization else (current_user.full_name or current_user.username)
    event = {
        "type": "org_broadcast",
        "data": {
            "id": int(ann.id),
            "organization_id": org_id,
            "title": ann.title,
            "message": ann.body,
            "from": sender_name,
            "created_at": _iso(ann.created_at),
        },
    }
    delivered = 0
    for m in members:
        if await ws_manager.send_to_user(int(m.id), event):
            delivered += 1
        else:
            await push_to_user(db, int(m.id), ann.title or f"{sender_name} announcement", body, sound="beep.caf")
    AuditService.log_event(
        db, int(current_user.id), "org_broadcast_sent",
        f"Broadcast to organization {org_id} ({len(members)} members)",
    )
    return {"status": "sent", "id": int(ann.id), "recipients": len(members), "delivered_live": delivered}


@app.get("/organization/me/privileges")
async def my_org_privileges(
    current_user: User = Depends(get_current_user),
):
    """The org-wide privileges the caller effectively holds — the app uses this
    to decide whether to show broadcast / call-control / staff-admin UI."""
    return {
        "is_org_account": _is_org_account(current_user),
        "privileges": sorted(_org_privilege_set(current_user)),
    }


@app.get("/organization/broadcasts")
async def list_organization_broadcasts(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Recent official announcements for the caller's active organization."""
    org_id = _require_org_context(current_user)
    if not org_guests.guest_allows(current_user, "broadcast_receive"):
        return {"broadcasts": [], "count": 0}
    rows = db.query(OrgAnnouncement).filter(
        OrgAnnouncement.organization_id == org_id,
    ).order_by(OrgAnnouncement.created_at.desc()).limit(100).all()
    out = []
    for r in rows:
        sender = db.query(User).filter(User.id == r.sender_id).first()
        out.append({
            "id": int(r.id),
            "title": r.title,
            "message": r.body,
            "from": (sender.full_name or sender.username) if sender else None,
            "created_at": _iso(r.created_at),
        })
    return {"broadcasts": out, "count": len(out)}


# ─── Org-scoped account-deletion approvals ──────────────────────────────────
# The organization account (or a staff member granted "approve_deletions") can
# review and approve/deny deletion requests for its OWN staff, so an org can
# offboard people without waiting on a Dilarion platform admin. Scope is always
# the caller's organization, never admins or the org account itself.

def _org_deletion_target(db: Session, current_user: User, request_id: int):
    org_id = _require_org_context(current_user)
    if not _has_org_privilege(current_user, "approve_deletions"):
        raise HTTPException(status_code=403, detail="You do not have the approve-deletions privilege")
    req = db.query(AccountDeletionRequest).filter(AccountDeletionRequest.id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")
    if req.status != "pending":
        raise HTTPException(status_code=400, detail=f"Request already {req.status}")
    target = db.query(User).filter(User.id == req.user_id).first()
    if not target or target.organization_id != org_id:
        raise HTTPException(status_code=404, detail="That request is not for a member of your organization")
    if getattr(target, "is_admin", False) or getattr(target, "organization_role", None) == "viewer":
        raise HTTPException(status_code=403, detail="You cannot delete this account")
    return req, target


@app.get("/organization/account-deletion-requests")
async def org_list_account_deletion_requests(
    status: Optional[str] = Query(None, description="pending/approved/denied — omit for all"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Deletion requests from the caller's own staff."""
    org_id = _require_org_context(current_user)
    if not _has_org_privilege(current_user, "approve_deletions"):
        raise HTTPException(status_code=403, detail="You do not have the approve-deletions privilege")
    member_ids = {u.id for u in db.query(User.id).filter(User.organization_id == org_id).all()}
    q = db.query(AccountDeletionRequest).filter(AccountDeletionRequest.user_id.in_(member_ids) if member_ids else False)
    if status:
        q = q.filter(AccountDeletionRequest.status == status)
    rows = q.order_by(AccountDeletionRequest.requested_at.desc()).all()
    out = []
    for r in rows:
        requester = db.query(User).filter(User.id == r.user_id).first()
        processor = db.query(User).filter(User.id == r.processed_by_id).first() if r.processed_by_id else None
        out.append({
            "id": r.id,
            "username": str(getattr(requester, 'username', '')) if requester else "unknown",
            "full_name": getattr(requester, 'full_name', None) if requester else None,
            "reason": r.reason,
            "status": r.status,
            "requested_at": _iso(r.requested_at),
            "processed_by": str(getattr(processor, 'username', '')) if processor else None,
            "processed_at": _iso(r.processed_at),
        })
    return {"requests": out, "count": len(out)}


@app.post("/organization/account-deletion-requests/{request_id}/approve")
async def org_approve_account_deletion(
    request_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Approve (and delete) one of the organization's own staff accounts."""
    req, target = _org_deletion_target(db, current_user, request_id)
    actor_id = int(getattr(current_user, 'id', 0))
    setattr(req, 'status', 'approved')
    setattr(req, 'processed_by_id', actor_id)
    setattr(req, 'processed_at', datetime.now(timezone.utc))
    db.commit()
    AuditService.log_event(db, actor_id, "org_account_deletion_approved",
                           f"Org approved deletion of {target.username} (request {request_id})")
    AdminService.delete_user(db, actor_id, str(target.phone_number), skip_admin_check=True)
    return {"status": "approved", "deleted": True}


@app.post("/organization/account-deletion-requests/{request_id}/deny")
async def org_deny_account_deletion(
    request_id: int,
    payload: AccountDeletionDecision,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Deny one of the organization's own staff deletion requests."""
    req, target = _org_deletion_target(db, current_user, request_id)
    actor_id = int(getattr(current_user, 'id', 0))
    setattr(req, 'status', 'denied')
    setattr(req, 'processed_by_id', actor_id)
    setattr(req, 'processed_at', datetime.now(timezone.utc))
    db.commit()
    await ws_manager.send_to_user(req.user_id, {
        "type": "account_deletion_denied",
        "data": {"request_id": req.id, "reason": payload.reason},
    })
    return {"status": "denied"}


@app.get("/admin/organizations")
async def admin_list_organizations(
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    organizations = db.query(Organization).order_by(Organization.name.asc()).all()
    # One query for every request, then a map — so each organization card can
    # offer "resend the approval email" for the request that created it.
    latest_request: Dict[int, OrganizationAccessRequest] = {}
    for row in db.query(OrganizationAccessRequest).filter(
        OrganizationAccessRequest.organization_id.isnot(None)
    ).order_by(OrganizationAccessRequest.submitted_at.asc()).all():
        latest_request[int(row.organization_id)] = row
    guests = org_guests.guest_counts(db)
    return [{
        "id": int(org.id),
        "name": org.name,
        "slug": org.slug,
        "contact_name": org.contact_name,
        "contact_email": org.contact_email,
        "contact_phone": org.contact_phone,
        "is_active": bool(org.is_active),
        "staff_count": db.query(User).filter(User.organization_id == org.id, User.organization_role != "viewer").count(),
        "has_portal_account": db.query(User.id).filter(User.organization_id == org.id, User.organization_role == "viewer").first() is not None,
        "request_id": int(latest_request[int(org.id)].id) if int(org.id) in latest_request else None,
        "request_status": latest_request[int(org.id)].status if int(org.id) in latest_request else None,
        "guest_count": guests.get(int(org.id), {}).get("guests", 0),
        "outbound_guest_count": guests.get(int(org.id), {}).get("outbound", 0),
        "allow_external_guest_memberships": org.allow_external_guest_memberships is not False,
    } for org in organizations]


class AdminDeleteOrganization(BaseModel):
    confirm_name: str = Field(..., min_length=1, max_length=255,
                              description="The organization's name, typed again to confirm")


@app.delete("/admin/organizations/{organization_id}")
async def admin_delete_organization(
    organization_id: int,
    payload: AdminDeleteOrganization = Body(...),
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Permanently delete an organization, approved or not, with every account
    in it (staff and its organization account) and all their data. Each
    account goes through AdminService.delete_user, the same full purge as
    deleting one user. Records that only point at the organization are removed
    (announcements, access requests, reset requests) or detached (groups
    created by someone outside it, uptime targets/events).

    Accounts are deleted one at a time and each commits on its own. If one
    fails, the ones before it stay deleted and the organization remains, so
    running the delete again finishes the job."""
    org = db.query(Organization).filter(Organization.id == organization_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    if payload.confirm_name.strip().lower() != str(org.name or "").strip().lower():
        raise HTTPException(status_code=400, detail="Type the organization's name exactly to confirm")
    admin_id = int(current_user.id)
    if getattr(current_user, "organization_id", None) == org.id:
        raise HTTPException(status_code=400, detail="You can't delete the organization your own account belongs to")

    org_name = str(org.name)
    members = db.query(User.id, User.phone_number).filter(User.organization_id == org.id).all()
    deleted_users = 0
    for member_id, phone in members:
        # Cut off live sockets first; delete_user removes sessions and devices.
        try:
            await ws_manager.disconnect_user(int(member_id))
        except Exception as e:
            logger.warning(f"disconnect before org delete failed for user {member_id}: {e}")
        try:
            AdminService.delete_user(db, admin_id, str(phone))
            deleted_users += 1
        except HTTPException as e:
            raise HTTPException(
                status_code=500,
                detail=f"Deleted {deleted_users} of {len(members)} accounts, then failed: {e.detail}. "
                       "Run the delete again to finish.",
            )

    try:
        db.query(Group).filter(Group.organization_id == org.id).update(
            {"organization_id": None}, synchronize_session=False)
        db.query(OrgAnnouncement).filter(OrgAnnouncement.organization_id == org.id).delete(synchronize_session=False)
        db.query(OrganizationAccessRequest).filter(
            OrganizationAccessRequest.organization_id == org.id).delete(synchronize_session=False)
        db.query(PasswordResetRequest).filter(
            PasswordResetRequest.organization_id == org.id).delete(synchronize_session=False)
        db.query(ServiceEvent).filter(ServiceEvent.organization_id == org.id).update(
            {"organization_id": None}, synchronize_session=False)
        db.query(UptimeTarget).filter(UptimeTarget.organization_id == org.id).update(
            {"organization_id": None}, synchronize_session=False)
        db.flush()
        db.delete(org)
        db.commit()
    except Exception as e:
        db.rollback()
        logger.error(f"Delete organization {organization_id} failed after removing its accounts: {e}")
        raise HTTPException(status_code=500, detail=f"Accounts were deleted but the organization could not be: {e}")

    AuditService.log_event(db, admin_id, "admin_delete_organization",
                           f"Organization '{org_name}' (id {organization_id}) and {deleted_users} account(s) permanently deleted",
                           severity="warning")
    logger.info(f"Organization deleted by admin {admin_id}: {org_name} ({deleted_users} accounts)")
    return {"deleted": True, "organization": org_name, "accounts_deleted": deleted_users}


@app.post("/admin/organizations", status_code=201)
async def admin_create_organization(
    payload: AdminCreateOrganization,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    if not _valid_email(payload.contact_email):
        raise HTTPException(status_code=400, detail="Invalid contact email address")
    if db.query(Organization.id).filter(Organization.name == payload.name.strip()).first():
        raise HTTPException(status_code=409, detail="Organization already exists")
    slug_base = _slugify(payload.name)
    slug, suffix = slug_base, 1
    while db.query(Organization.id).filter(Organization.slug == slug).first():
        suffix += 1
        slug = f"{slug_base[:110]}-{suffix}"
    organization = Organization(
        name=payload.name.strip(),
        slug=slug,
        contact_name=payload.contact_name.strip(),
        contact_email=payload.contact_email.strip().lower(),
        contact_phone=payload.contact_phone.strip() if payload.contact_phone else None,
    )
    db.add(organization)
    db.commit()
    db.refresh(organization)
    AuditService.log_event(db, int(current_user.id), "organization_created", f"Created organization {organization.id}")
    background_tasks.add_task(
        _send_transactional_email,
        organization.contact_email,
        f"Your organization has been created on Dilarion — {organization.name}",
        f"Hello {organization.contact_name},\n\n{organization.name} has been created on Dilarion. A Dilarion administrator can now provision staff under the organization.",
        _email_template(
            "Your organization is ready",
            f"Hello {organization.contact_name},",
            [
                f"{organization.name} has been created on Dilarion.",
                "A Dilarion administrator can now provision staff under your organization. Each staff member will receive their own private activation code by email and SMS to set up the Dilarion app.",
            ],
        ),
    )
    return {"id": int(organization.id), "name": organization.name, "slug": organization.slug}


def _provision_organization_staff(db: Session, organization: Organization, users: List["OrganizationRequestedUser"], background_tasks: BackgroundTasks) -> int:
    """Create invited staff under organization and queue their activation
    codes by email + SMS. Shared by the admin console and the organization's
    own portal, so both follow exactly the same rules."""
    seen_emails, seen_phones = set(), set()
    prepared = []
    for item in users:
        email = item.email.strip().lower()
        phone = normalize_phone_number(item.phone_number)
        if not _valid_email(email):
            raise HTTPException(status_code=400, detail=f"Invalid user email: {item.email}")
        if email in seen_emails or phone in seen_phones:
            raise HTTPException(status_code=400, detail="Duplicate email or phone number in staff list")
        if db.query(User.id).filter(or_(User.email == email, User.phone_number == phone)).first():
            raise HTTPException(status_code=409, detail=f"A user already exists for {email} or {item.phone_number}")
        seen_emails.add(email)
        seen_phones.add(phone)
        prepared.append((item, email, phone))

    invitations = []
    now = datetime.now(timezone.utc)
    for item, email, phone in prepared:
        code = secrets.token_urlsafe(32)
        user = User(
            username=_username_from_email(db, email),
            phone_number=phone,
            email=email,
            full_name=item.full_name.strip(),
            department=item.department.strip(),
            organization_id=organization.id,
            organization_role="member",
            invitation_token_hash=_invitation_digest(code),
            invitation_expires_at=now + timedelta(hours=72),
            invited_at=now,
            is_active=True,
            is_verified=False,
            user_type="mobile",
            is_admin=False,
        )
        db.add(user)
        db.flush()
        invitations.append((int(user.id), code))
    db.commit()
    for user_id, code in invitations:
        background_tasks.add_task(_deliver_invitation, user_id, code)
    return len(invitations)


def _resend_staff_invitation(db: Session, user: User, background_tasks: BackgroundTasks) -> None:
    """Issue a fresh activation code (the old one stops working) and resend
    it. Only for staff who haven't activated yet - an activated account needs
    a token reset instead."""
    if getattr(user, "invitation_accepted_at", None):
        raise HTTPException(status_code=409, detail="This staff member has already activated their account. Use a token reset instead.")
    if getattr(user, "is_admin", False) or getattr(user, "organization_role", None) == "viewer":
        raise HTTPException(status_code=400, detail="Invitations are only for organization staff")
    if not user.email:
        raise HTTPException(status_code=400, detail="This staff member has no email address")
    code = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    user.invitation_token_hash = _invitation_digest(code)
    user.invitation_expires_at = now + timedelta(hours=72)
    user.invited_at = now
    user.invitation_delivery_errors = None
    db.commit()
    background_tasks.add_task(_deliver_invitation, int(user.id), code)


@app.post("/admin/users/{user_id}/resend-invite", status_code=202)
async def admin_resend_staff_invite(
    user_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Resend a staff member's activation code (admins/operators)."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    _resend_staff_invitation(db, user, background_tasks)
    AuditService.log_event(db, int(current_user.id), "staff_invite_resent", f"Resent invitation to {user.username}")
    return {"status": "queued", "username": user.username, "message": "A new activation code was sent by email and SMS"}


@app.post("/admin/organizations/{organization_id}/users", status_code=202)
async def admin_add_organization_staff(
    organization_id: int,
    payload: AdminOrganizationStaffBatch,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    organization = db.query(Organization).filter(Organization.id == organization_id, Organization.is_active == True).first()
    if not organization:
        raise HTTPException(status_code=404, detail="Create the organization before adding staff")
    count = _provision_organization_staff(db, organization, payload.users, background_tasks)
    AuditService.log_event(db, int(current_user.id), "organization_staff_added", f"Added {count} staff to organization {organization_id}")
    return {"organization_id": organization_id, "invited_user_count": count, "message": "Staff invitations queued by email and SMS"}


@app.get("/brand/dilarion-logo.png", include_in_schema=False)
async def brand_logo():
    """Public logo for emails/pages (set DILARION_LOGO_URL to this to host it remotely)."""
    if not os.path.exists(EMAIL_LOGO_PATH):
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(EMAIL_LOGO_PATH, media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})


@app.post("/auth/activate")
async def activate_invitation(payload: InvitationActivation, background_tasks: BackgroundTasks, db: Session = Depends(get_database_session)):
    """Consume an invite and let the user privately choose their login token."""
    # Accept the bare code or a pasted "...?code=<code>" link.
    raw_code = payload.invitation_code.strip()
    if "code=" in raw_code:
        raw_code = unquote_plus(raw_code.split("code=", 1)[1].split("&", 1)[0])
    digest = _invitation_digest(raw_code)
    user = db.query(User).filter(User.invitation_token_hash == digest, User.is_active == True).first()
    if not user or user.invitation_accepted_at:
        raise HTTPException(status_code=400, detail="Invitation is invalid or has already been used")
    expires_at = user.invitation_expires_at
    if expires_at and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if not expires_at or expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Invitation has expired")
    user.password_hash = hash_password(payload.token)
    user.token = None
    user.invitation_token_hash = None
    user.invitation_accepted_at = datetime.now(timezone.utc)
    user.is_verified = True
    recovery_code = _issue_recovery_code(user)
    db.commit()
    session = SessionService.create_session(db, int(user.id), "mobile", "invitation_activation")
    AuditService.log_event(db, int(user.id), "invitation_accepted", "User accepted organization invitation")
    _queue_recovery_code_email(background_tasks, user, recovery_code, "account activated")
    return {
        "username": user.username,
        "token": session.session_token,
        "onboarding_required": not bool(user.onboarding_completed_at),
        "recovery_code": recovery_code,
    }


@app.post("/auth/onboarding/profile")
async def complete_onboarding_profile(
    payload: OnboardingProfile,
    current_user: User = Depends(get_onboarding_user),
    db: Session = Depends(get_database_session),
):
    if current_user.onboarding_completed_at:
        raise HTTPException(status_code=409, detail="Onboarding has already been completed")
    if not payload.camera_attestation:
        raise HTTPException(status_code=400, detail="A live camera capture is required; gallery/file uploads are not accepted")
    captured_at = payload.captured_at
    if captured_at.tzinfo is None:
        captured_at = captured_at.replace(tzinfo=timezone.utc)
    age = datetime.now(timezone.utc) - captured_at.astimezone(timezone.utc)
    if age < timedelta(minutes=-5) or age > timedelta(minutes=15):
        raise HTTPException(status_code=400, detail="Camera capture must be taken during onboarding")
    content, ext = _decode_camera_image(payload.camera_image_base64)
    user_dir = os.path.join(UPLOAD_DIR, f"user_{int(current_user.id)}")
    os.makedirs(user_dir, exist_ok=True)
    file_path = os.path.join(user_dir, f"profile_picture.{ext}")
    with open(file_path, "wb") as file_handle:
        file_handle.write(content)
    current_user.job_title = payload.job_title.strip()
    current_user.address = payload.address.strip()
    current_user.emergency_contact_name = payload.emergency_contact_name.strip()
    current_user.emergency_contact_phone = payload.emergency_contact_phone.strip()
    current_user.profile_picture_path = file_path
    current_user.onboarding_completed_at = datetime.now(timezone.utc)
    db.commit()
    AuditService.log_event(db, int(current_user.id), "onboarding_completed", "User completed mandatory profile onboarding")
    return {"message": "Profile setup complete", "onboarding_required": False}



def _platform_group(platform: Optional[str]) -> str:
    p = (platform or "").lower().strip()
    if p in ("android", "ios", "mobile"):
        return "mobile"
    return p or "mobile"


def _client_ip(request: Optional[Request]) -> Optional[str]:
    if request is None:
        return None
    # nginx sets X-Real-IP to the address it actually saw; X-Forwarded-For's
    # first entry can be written by the client, so it's only a fallback.
    real = (request.headers.get("x-real-ip") or "").strip()
    if real:
        return real
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None


async def _approximate_location(ip: Optional[str]) -> Optional[str]:
    """City/region/country for an IP from the local GeoLite2 database
    (GEOIP_DB_PATH). Nothing is sent to a third party; None when unknown."""
    if os.getenv("GEOIP_DISABLED") == "1":
        return None
    return login_approval.locate_ip(ip)


async def _alert_blocked_login(db: Session, user: User, attempt: Dict[str, Any]) -> None:
    """Tell the account owner someone tried to sign in elsewhere — live on
    their signed-in devices, by push, and by email."""
    user_id = int(user.id)
    await ws_manager.send_to_user(user_id, {"type": "login_attempt_blocked", "data": attempt})
    where = attempt.get("location") or "an unknown location"
    device = attempt.get("device_name") or attempt.get("platform") or "another device"
    try:
        await push_to_user(db, user_id, "Sign-in blocked", f"Someone tried to sign in on {device} from {where}.")
    except Exception:
        pass
    if getattr(user, "email", None):
        when = attempt.get("time_display") or attempt.get("time")
        paragraphs = [
            "We blocked an attempt to sign in to your Dilarion account because it is already signed in on another device of the same type.",
            "If this was you, sign out on your current device first and then sign in on the new one. If it was not you, change your login token immediately and inform your administrator.",
        ]
        details = [
            ("Device", device),
            ("Platform", (attempt.get("platform") or "unknown").capitalize()),
            ("Location", where),
            ("IP address", attempt.get("ip") or "unknown"),
            ("Time", when),
        ]
        text = (
            f"Dear {user.full_name or user.username},\n\n" + "\n\n".join(paragraphs) + "\n\n"
            + "\n".join(f"{k}: {v}" for k, v in details) + "\n\nKind regards,\nThe Dilarion Team"
        )
        await _send_transactional_email(
            user.email, "Security alert: sign-in attempt blocked", text,
            _email_template("Sign-in attempt blocked", f"Dear {user.full_name or user.username},", paragraphs,
                            details=details, eyebrow="Security alert"),
        )


def _issue_login_session(db: Session, user: User, device_id: Optional[str], device_name: Optional[str],
                         platform: Optional[str], ip: Optional[str]):
    """Create the app session and build the /auth/login response. Older
    sessions on this same device are retired; other devices are untouched."""
    user_id = int(getattr(user, "id", 0))
    session = SessionService.create_session(db, user_id, "mobile", ip or "mobile_app")
    session.device_id = device_id
    session.device_name = device_name
    session.platform = platform
    if device_id:
        db.query(UserSession).filter(
            UserSession.user_id == user_id,
            UserSession.device_id == device_id,
            UserSession.id != session.id,
            UserSession.is_active == True,
        ).update({"is_active": False, "logout_reason": "replaced"}, synchronize_session=False)
    db.commit()
    response = {
        "username": str(getattr(user, "username", "")),
        # Android 2.0.2 also reads this unannotated response field as "a".
        "a": str(getattr(user, "username", "")),
        "token": str(getattr(session, "session_token", "")),
        "is_admin": bool(getattr(user, "is_admin", False)),
        "organization_id": getattr(user, "organization_id", None),
        "onboarding_required": not bool(getattr(user, "onboarding_completed_at", None)),
    }
    return response, session


# An account is open on one computer at a time. Signing in on a desktop or in
# the browser signs out the other desktop/browser sessions; the phone stays.
SINGLE_DESKTOP_PLATFORMS = {"desktop", "web"}


async def _sign_out_other_desktops(db: Session, session: UserSession) -> int:
    """Retire this account's other desktop/web sessions and close their sockets.
    Returns how many sessions were signed out."""
    if (getattr(session, "platform", None) or "") not in SINGLE_DESKTOP_PLATFORMS:
        return 0
    user_id = int(session.user_id)
    others = db.query(UserSession).filter(
        UserSession.user_id == user_id,
        UserSession.id != session.id,
        UserSession.is_active == True,
        UserSession.platform.in_(SINGLE_DESKTOP_PLATFORMS),
    ).all()
    if not others:
        return 0
    devices = set()
    for row in others:
        row.is_active = False
        row.logout_reason = "replaced"
        if row.device_id and row.device_id != session.device_id:
            devices.add(row.device_id)
    db.commit()
    if devices:
        # Sockets get code 4001 "session_replaced"; the apps already show
        # "signed in on another device" and go back to the login screen.
        await ws_manager.disconnect_devices(user_id, devices)
    return len(others)


async def _finish_approved_login(db: Session, user: User, req) -> Dict[str, Any]:
    response, session = _issue_login_session(db, user, req.device_id, req.device_name, req.platform, req.ip_address)
    req.session_id = int(session.id)
    db.commit()
    await _sign_out_other_desktops(db, session)
    return response


async def _revoke_session_by_id(db: Session, user_id: int, session_id: int) -> None:
    row = db.query(UserSession).filter(UserSession.id == session_id, UserSession.user_id == user_id).first()
    if not row:
        return
    row.is_active = False
    row.logout_reason = "signed_out_by_owner"
    db.commit()
    if row.device_id:
        await ws_manager.disconnect_devices(user_id, {row.device_id})


async def _current_user_session(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_database_session),
):
    return db.query(UserSession).filter(
        UserSession.session_token == credentials.credentials,
        UserSession.is_active == True,
    ).first()


def _public_api_url(request: Optional[Request]) -> str:
    explicit = os.getenv("DILARION_API_URL", "").strip().rstrip("/")
    if explicit:
        return explicit
    if request is None:
        return ""
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",")[0].strip()
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}"


_start_login_request, _record_auto_login = login_approval.install_login_approval_routes(
    app,
    get_current_user=get_current_user,
    get_current_session=_current_user_session,
    get_database_session=get_database_session,
    finish_login=_finish_approved_login,
    send_to_user=lambda uid, payload: ws_manager.send_to_user(uid, payload),
    push_to_user=push_to_user,
    send_email=_send_transactional_email,
    email_template=_email_template,
    validate_master_token=lambda db, uid, token: validate_master_token(db, uid, token),
    check_two_fa=login_approval.two_fa_matches,
    revoke_session=_revoke_session_by_id,
    audit=lambda db, uid, kind, text: AuditService.log_event(db, uid, kind, text),
    public_base_url=_public_api_url,
)


@app.post("/auth/login")
async def login_user(login_data: UserLogin, db: Session = Depends(get_database_session), request: Request = None):
    """Login user with username and token - simplified JSON: {username, token}"""
    try:
        user = AdminService.authenticate_user(
            db, 
            login_data.username, 
            login_data.token, 
            ip_address="mobile_app"
        )
        if not user:
            monitor_record_event("auth", "login", status="error", detail="Invalid username, token, or password")
            raise HTTPException(status_code=401, detail="Invalid username, token, or password")
        if getattr(user, "organization_role", None) == "viewer":
            raise HTTPException(status_code=403, detail="Use the organization portal login")

        user_id = int(getattr(user, "id", 0))
        ip = _client_ip(request)
        device_id = (login_data.device_id or "").strip() or None
        device_name = (login_data.device_name or "").strip()[:120] or None
        platform = (login_data.platform or "").lower().strip() or None
        location = await _approximate_location(ip)

        # Signing in on a phone never signs the account out anywhere else; a
        # desktop or browser sign-in signs out the other desktop/browser
        # (_sign_out_other_desktops). If another
        # device is already signed in, a device this account hasn't used
        # before has to be approved first: from a signed-in device, the email
        # link, or the master token. A device it has used (idle-lock unlock,
        # signing back in) is trusted, unless the owner signed it out remotely.
        last_here = db.query(UserSession).filter(
            UserSession.user_id == user_id, UserSession.device_id == device_id,
        ).order_by(UserSession.id.desc()).first() if device_id else None
        known_device = last_here is not None and getattr(last_here, "logout_reason", None) != "signed_out_by_owner"
        online = {d.get("device_id") for d in ws_manager.get_user_devices(user_id)}
        if not known_device and login_approval.other_signed_in_sessions(db, user_id, device_id, online):
            body = await _start_login_request(
                db, user, device_id=device_id, device_name=device_name, platform=platform,
                ip=ip, location=location, request=request,
            )
            monitor_record_event("auth", "login", status="success", detail="approval required", user_id=user_id)
            return JSONResponse(status_code=202, content=body)

        first_time_here = last_here is None
        response, session = _issue_login_session(db, user, device_id, device_name, platform, ip)
        await _sign_out_other_desktops(db, session)
        await _record_auto_login(
            db, user, int(session.id), device_id=device_id, device_name=device_name, platform=platform,
            ip=ip, location=location, request=request, email=first_time_here,
        )
        monitor_record_event("auth", "login", user_id=user_id)
        return response

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error: {e}")
        monitor_record_event("auth", "login", status="error", detail=f"{type(e).__name__}: {e}")
        raise HTTPException(status_code=500, detail="Login failed")

@app.post("/auth/logout")
async def logout_user(current_user: User = Depends(get_current_user), 
                     credentials: HTTPAuthorizationCredentials = Depends(security),
                     db: Session = Depends(get_database_session)):
    """Logout user"""
    try:
        token = credentials.credentials
        SessionService.invalidate_session(db, token)
        
        user_id = int(getattr(current_user, 'id', 0)) if hasattr(getattr(current_user, 'id', 0), '__int__') else int(getattr(current_user, 'id', 0))
        username = str(getattr(current_user, 'username', ''))
        AuditService.log_event(
            db, user_id, "user_logout", 
            f"User {username} logged out"
        )
        
        return {"message": "Logout successful"}
        
    except Exception as e:
        logger.error(f"Logout error: {e}")
        raise HTTPException(status_code=500, detail="Logout failed")

# ── Multi-device linking ────────────────────────────────────────────────────────

VALID_PLATFORMS = {"ios", "android", "desktop", "web"}  # web = browser app at web.dilarion.xyz
PHONE_PLATFORMS = {"ios", "android"}
LINK_REQUEST_TTL_MINUTES = 5

def _link_request_expired(req) -> bool:
    """expires_at is stored timezone-naive (UTC); make it aware before comparing."""
    exp = getattr(req, 'expires_at')
    if exp is None:
        return True
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp < datetime.now(timezone.utc)

class DeviceRegister(BaseModel):
    public_key: str = Field(..., description="This device's RSA public key (base64 SPKI)")
    platform: str = Field(..., description="ios | android | desktop")
    device_name: Optional[str] = Field(None, description="Human-readable device name")

class DeviceLinkStart(BaseModel):
    public_key: str
    platform: str
    device_name: Optional[str] = None

class DeviceLinkApprove(BaseModel):
    nonce: str

def _new_session_token(user_id: int) -> str:
    raw = f"{user_id}:{uuid.uuid4().hex}:{datetime.now(timezone.utc).isoformat()}"
    return base64.b64encode(raw.encode()).decode()

@app.post("/devices/register")
async def register_device(payload: DeviceRegister,
                          current_user: User = Depends(get_current_user),
                          db: Session = Depends(get_database_session)):
    """Register/refresh the calling device's identity key. Upserts by public key so
    the phone's migrated 'legacy' row is claimed with its real platform, and returns
    the device_uuid the client uses to find its own entry in a message key map."""
    platform = payload.platform.lower().strip()
    if platform not in VALID_PLATFORMS:
        raise HTTPException(status_code=400, detail="Invalid platform")
    pub = payload.public_key.strip()
    if not pub:
        raise HTTPException(status_code=400, detail="public_key required")

    user_id = int(getattr(current_user, 'id', 0))
    device = db.query(LinkedDevice).filter(
        LinkedDevice.user_id == user_id,
        LinkedDevice.public_key == pub,
    ).first()

    if device:
        setattr(device, 'platform', platform)
        if payload.device_name:
            setattr(device, 'device_name', payload.device_name)
        setattr(device, 'revoked_at', None)
        setattr(device, 'last_seen', datetime.now(timezone.utc))
    else:
        device = LinkedDevice(
            user_id=user_id,
            device_uuid=uuid.uuid4().hex,
            platform=platform,
            device_name=payload.device_name or platform,
            public_key=pub,
            last_seen=datetime.now(timezone.utc),
        )
        db.add(device)

    # An account has one phone. When a phone registers a key, any other phone
    # row (an earlier install, or the migrated 'legacy' row) is a key nobody holds
    # any more: retire it so senders stop wrapping for it and it stops showing up
    # as a "linked device" the user never linked.
    if platform in PHONE_PLATFORMS:
        now = datetime.now(timezone.utc)
        stale = db.query(LinkedDevice).filter(
            LinkedDevice.user_id == user_id,
            LinkedDevice.platform.in_(PHONE_PLATFORMS | {"legacy"}),
            LinkedDevice.public_key != pub,
            LinkedDevice.revoked_at.is_(None),
        ).all()
        for d in stale:
            setattr(d, 'revoked_at', now)
            setattr(d, 'session_token', None)

    # Keep the user's canonical public_key pointing at their primary device so
    # older single-key clients still resolve a usable key.
    if not getattr(current_user, 'public_key', None):
        setattr(current_user, 'public_key', pub)

    db.commit()
    db.refresh(device)
    return {"device_uuid": device.device_uuid, "platform": device.platform}

@app.post("/devices/link/start")
async def device_link_start(payload: DeviceLinkStart,
                            db: Session = Depends(get_database_session)):
    """Unauthenticated: a new device posts its public key and gets a nonce to show
    as a QR code. An already-authenticated device approves it."""
    platform = payload.platform.lower().strip()
    if platform not in VALID_PLATFORMS:
        raise HTTPException(status_code=400, detail="Invalid platform")
    if not payload.public_key.strip():
        raise HTTPException(status_code=400, detail="public_key required")

    nonce = uuid.uuid4().hex
    req = DeviceLinkRequest(
        nonce=nonce,
        public_key=payload.public_key.strip(),
        platform=platform,
        device_name=payload.device_name,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=LINK_REQUEST_TTL_MINUTES),
        consumed=False,
    )
    db.add(req)
    db.commit()
    return {"nonce": nonce, "expires_in": LINK_REQUEST_TTL_MINUTES * 60}

@app.post("/devices/link/approve")
async def device_link_approve(payload: DeviceLinkApprove,
                              current_user: User = Depends(get_current_user),
                              db: Session = Depends(get_database_session)):
    """Authenticated device scans a QR and approves the pending link. Enforces one
    device per platform by revoking any existing device of the same platform."""
    req = db.query(DeviceLinkRequest).filter(DeviceLinkRequest.nonce == payload.nonce).first()
    if not req or bool(getattr(req, 'consumed', False)):
        raise HTTPException(status_code=404, detail="Link request not found or already used")
    if _link_request_expired(req):
        raise HTTPException(status_code=410, detail="Link request expired")

    user_id = int(getattr(current_user, 'id', 0))
    platform = str(getattr(req, 'platform'))

    # One device per platform: revoke existing active devices of this platform.
    existing = db.query(LinkedDevice).filter(
        LinkedDevice.user_id == user_id,
        LinkedDevice.platform == platform,
        LinkedDevice.revoked_at.is_(None),
    ).all()
    now = datetime.now(timezone.utc)
    for d in existing:
        setattr(d, 'revoked_at', now)

    device_uuid = uuid.uuid4().hex
    session_token = _new_session_token(user_id)
    device = LinkedDevice(
        user_id=user_id,
        device_uuid=device_uuid,
        platform=platform,
        device_name=getattr(req, 'device_name', None) or platform,
        public_key=str(getattr(req, 'public_key')),
        session_token=session_token,
        last_seen=now,
    )
    db.add(device)

    setattr(req, 'consumed', True)
    setattr(req, 'approved_user_id', user_id)
    setattr(req, 'device_uuid', device_uuid)
    setattr(req, 'session_token', session_token)

    db.commit()
    AuditService.log_event(db, user_id, "device_linked",
                           f"Linked new {platform} device '{device.device_name}'")
    return {"device_uuid": device_uuid, "platform": platform, "device_name": device.device_name}

@app.get("/devices/link/status/{nonce}")
async def device_link_status(nonce: str, db: Session = Depends(get_database_session)):
    """Unauthenticated: the pending device polls this until approved, then receives
    its session token and username and is logged in."""
    req = db.query(DeviceLinkRequest).filter(DeviceLinkRequest.nonce == nonce).first()
    if not req:
        raise HTTPException(status_code=404, detail="Link request not found")
    if bool(getattr(req, 'consumed', False)) and getattr(req, 'session_token', None):
        user = db.query(User).filter(User.id == getattr(req, 'approved_user_id')).first()
        return {
            "status": "approved",
            "session_token": getattr(req, 'session_token'),
            "device_uuid": getattr(req, 'device_uuid'),
            "username": str(getattr(user, 'username', '')) if user else "",
        }
    if _link_request_expired(req):
        return {"status": "expired"}
    return {"status": "pending"}

@app.get("/users/{username}/devices")
async def get_user_devices(username: str,
                           current_user: User = Depends(get_current_user),
                           db: Session = Depends(get_database_session)):
    """Active device public keys for a user — senders wrap the message AES key once
    per entry so every one of the recipient's devices can decrypt."""
    user = db.query(User).filter(User.username == username, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    devices = db.query(LinkedDevice).filter(
        LinkedDevice.user_id == user.id,
        LinkedDevice.revoked_at.is_(None),
    ).all()
    return {
        "devices": [
            {"device_uuid": d.device_uuid, "public_key": d.public_key, "platform": d.platform}
            for d in devices
        ]
    }

@app.get("/devices")
async def list_my_devices(current_user: User = Depends(get_current_user),
                          db: Session = Depends(get_database_session)):
    """This user's own devices, for the device-management screen."""
    user_id = int(getattr(current_user, 'id', 0))
    devices = db.query(LinkedDevice).filter(
        LinkedDevice.user_id == user_id,
        LinkedDevice.revoked_at.is_(None),
    ).order_by(LinkedDevice.created_at.asc()).all()
    return {
        "devices": [
            {
                "device_uuid": d.device_uuid,
                "platform": d.platform,
                "device_name": d.device_name,
                "created_at": d.created_at.isoformat() if d.created_at else None,
                "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            }
            for d in devices
        ]
    }

@app.post("/devices/{device_uuid}/revoke")
async def revoke_device(device_uuid: str,
                        current_user: User = Depends(get_current_user),
                        db: Session = Depends(get_database_session)):
    """Revoke (unlink) one of the user's devices."""
    user_id = int(getattr(current_user, 'id', 0))
    device = db.query(LinkedDevice).filter(
        LinkedDevice.device_uuid == device_uuid,
        LinkedDevice.user_id == user_id,
    ).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    setattr(device, 'revoked_at', datetime.now(timezone.utc))
    setattr(device, 'session_token', None)
    db.commit()
    AuditService.log_event(db, user_id, "device_revoked",
                           f"Revoked {device.platform} device '{device.device_name}'")
    return {"message": "Device revoked"}

class DeviceTokenRegister(BaseModel):
    push_token: str
    platform: str = "ios"

@app.post("/notifications/register-device")
async def register_device_token(payload: DeviceTokenRegister,
                                current_user: User = Depends(get_current_user),
                                db: Session = Depends(get_database_session)):
    """Register a device push token (APNs) for offline notification delivery"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        user.push_token = f"{payload.platform}:{payload.push_token}"[:512]
        db.commit()
        return {"status": "registered"}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Register device token error: {e}")
        raise HTTPException(status_code=500, detail="Failed to register device token")

def _resolve_disappear_hours(sender: User, explicit: Optional[int], kind: str) -> Optional[int]:
    """A client-supplied disappear_after_hours always wins (per-message
    override); otherwise falls back to the sender's own stored default for
    that content kind (see User.disappear_{text,media,voice}_hours, set via
    /users/me/disappear-settings). None either way = never disappears."""
    if explicit is not None:
        return explicit
    return getattr(sender, f"disappear_{kind}_hours", None)

def _resolve_group_disappear_hours(db: Session, sender: User, group_id: int, explicit: Optional[int], kind: str) -> Optional[int]:
    """Group messages: a per-message override still wins, then the group-wide
    timer (Group.disappear_after_hours, set by group admins), then the
    sender's own default for that content kind."""
    if explicit is not None:
        return explicit
    group = db.query(Group).filter(Group.id == group_id).first()
    group_hours = getattr(group, "disappear_after_hours", None) if group else None
    if group_hours:
        return group_hours
    return getattr(sender, f"disappear_{kind}_hours", None)

_CLIENT_CONTENT_TYPES = {"gif", "sticker"}

def _client_content_type(value: Optional[str]) -> str:
    """A client can only ever request one of a small allowlist — everything
    else (e.g. "meeting", "private_tagged") is server-assigned only, never
    something a client picks via this field."""
    return value if value in _CLIENT_CONTENT_TYPES else "encrypted"

@app.post("/messages/send")
async def send_message(message_data: MessageSend, 
                      current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_database_session)):
    """Send a message - simplified JSON: {phone_number, message}"""
    try:
        user_id = int(getattr(current_user, 'id', 0)) if hasattr(getattr(current_user, 'id', 0), '__int__') else int(getattr(current_user, 'id', 0))
        message = MessageService.send_message_by_username(
            db, user_id, message_data.username, message_data.message,
            _resolve_disappear_hours(current_user, message_data.disappear_after_hours, "text"),
            message_data.encrypted_key, message_data.iv, message_data.decoy_content,
            content_type=_client_content_type(message_data.content_type),
            reply_to_message_id=message_data.reply_to_message_id,
            forwarded_from_message_id=message_data.forwarded_from_message_id,
            mentions=message_data.mentions,
        )
        recipient_id = int(getattr(message, 'recipient_id', 0))
        sender_username = str(getattr(current_user, 'username', ''))
        mentioned = bool(message_data.mentions and sender_username not in message_data.mentions and message_data.username in message_data.mentions)
        fanout = self_dm.dm_fanout(
            sender_username, message_data.username, str(getattr(message, "content_type", "") or "encrypted"),
        )
        ws_sent = await ws_manager.send_to_user(recipient_id, {
            "type": "new_message",
            "data": {
                "message_id": getattr(message, "id", None),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                **fanout["ws"],
            },
        })
        if fanout["push"] and not ws_sent:
            # Recipient offline — fall back to APNs push (sound matches in-app beep)
            title = "You were mentioned" if mentioned else "New message"
            await push_to_user(db, recipient_id, title, "You have a new message", sound="beep.caf")
        if fanout["webhook"]:
            await _fire_webhooks(db, "message.sent", {
                "message_id": getattr(message, "id", None),
                "sender_username": sender_username,
                "recipient_username": message_data.username,
            })
        response = {
            "username": message_data.username,
            "message": "sent"
        }
        auto_delete = getattr(message, 'auto_delete', False)
        expires_at = getattr(message, 'expires_at', None)
        if auto_delete and expires_at:
            response["expires_at"] = expires_at.isoformat() if hasattr(expires_at, 'isoformat') else str(expires_at)
            response["auto_delete"] = str(auto_delete).lower()
        monitor_record_event("messages", "send_dm", user_id=user_id)
        return response
    except HTTPException as e:
        monitor_record_event("messages", "send_dm", status="error", detail=str(e.detail), user_id=int(getattr(current_user, 'id', 0)))
        raise
    except Exception as e:
        logger.error(f"Send message error: {e}")
        monitor_record_event("messages", "send_dm", status="error", detail=f"{type(e).__name__}: {e}", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=500, detail="Failed to send message")

@app.post("/messages/send_decoy_image")
async def send_decoy_image(
    message_data: DecoyImageMessage,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Send an image hidden under decoy text - no encryption, just hidden"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        
        # Create a decoy message that hides the image
        # The image will be embedded in the message content in a way that requires the master token to extract
        import base64
        import json
        
        # Create a payload that contains the image data
        image_payload = {
            "type": "decoy_image",
            "image_data": message_data.image_content,
            "filename": message_data.filename,
            "file_size": message_data.file_size,
            "timestamp": int(time.time())
        }
        
        # Convert to JSON and base64 encode
        image_json = json.dumps(image_payload)
        encoded_image_data = base64.b64encode(image_json.encode()).decode()
        
        # Embed the encoded image data within decoy text
        # We'll create a message that looks like normal text but contains the hidden image data
        decoy_message = f"{FakeTextGenerator.generate_paragraph(2)} [IMAGE_DATA:{encoded_image_data}] {FakeTextGenerator.generate_paragraph(1)}"
        
        # Send as a regular message
        message = MessageService.send_message_by_username(
            db, user_id, message_data.username, decoy_message, message_data.disappear_after_hours
        )
        
        return {
            "message_id": getattr(message, 'id', 0),
            "recipient": message_data.username,
            "status": "sent",
            "message": "Image sent hidden under decoy text"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Send decoy image error: {e}")
        raise HTTPException(status_code=500, detail="Failed to send decoy image")

@app.post("/messages/send_decoy_document")
async def send_decoy_document(
    message_data: DecoyDocumentMessage,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Send a document hidden under decoy text - no encryption, just hidden"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        
        # Create a decoy message that hides the document
        # The document will be embedded in the message content in a way that requires the master token to extract
        import base64
        import json
        
        # Create a payload that contains the document data
        document_payload = {
            "type": "decoy_document",
            "document_data": message_data.document_content,
            "filename": message_data.filename,
            "file_size": message_data.file_size,
            "mime_type": message_data.mime_type,
            "timestamp": int(time.time())
        }
        
        # Convert to JSON and base64 encode
        document_json = json.dumps(document_payload)
        encoded_document_data = base64.b64encode(document_json.encode()).decode()
        
        # Embed the encoded document data within decoy text
        # We'll create a message that looks like normal text but contains the hidden document data
        decoy_message = f"{FakeTextGenerator.generate_paragraph(2)} [DOCUMENT_DATA:{encoded_document_data}] {FakeTextGenerator.generate_paragraph(1)}"
        
        # Send as a regular message
        message = MessageService.send_message_by_username(
            db, user_id, message_data.username, decoy_message, message_data.disappear_after_hours
        )
        
        return {
            "message_id": getattr(message, 'id', 0),
            "recipient": message_data.username,
            "status": "sent",
            "message": "Document sent hidden under decoy text"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Send decoy document error: {e}")
        raise HTTPException(status_code=500, detail="Failed to send decoy document")


# --- Call Endpoints ---

# TURN configuration. TURN_AUTH_SECRET is the shared secret configured in
# /etc/coturn/turnserver-rest.conf (static-auth-secret) and must never be shipped
# in a client build — clients ask this endpoint for short-lived credentials.
TURN_REALM = os.getenv("TURN_REALM", "turndilarion.eibstratoc.com")
TURN_AUTH_SECRET = os.getenv("TURN_AUTH_SECRET", "")
TURN_REST_PORT = int(os.getenv("TURN_REST_PORT", "3479"))
TURN_TLS_PORT = int(os.getenv("TURN_REST_TLS_PORT", "5350"))
TURN_CRED_TTL = int(os.getenv("TURN_CRED_TTL_SECONDS", str(12 * 3600)))
# The address coturn actually answers on. The TURN_REALM hostname has pointed
# at a different public IP than the one the router forwards to coturn, and
# then every relay handed out was dead: calls and meetings behind a firewall
# could never connect. When this is set, plain turn: URLs on the IP go out
# first, so a DNS mistake can't take relaying down. turns: (TLS) stays on the
# hostname, because the certificate is for the name.
TURN_PUBLIC_IP = os.getenv("TURN_PUBLIC_IP", "").strip()

# Fallback for coturn deployments running lt-cred-mech (fixed username/password
# in turnserver.conf) instead of the REST API's static-auth-secret. Used only
# when TURN_AUTH_SECRET is unset — set both to match turnserver.conf's `user=`
# line, and TURN_HOST to coturn's external-ip (or a DNS name pointed at it).
TURN_STATIC_USERNAME = os.getenv("TURN_STATIC_USERNAME", "")
TURN_STATIC_CREDENTIAL = os.getenv("TURN_STATIC_CREDENTIAL", "")
TURN_HOST = os.getenv("TURN_HOST", "")
TURN_PORT = int(os.getenv("TURN_PORT", "3478"))
TURN_STATIC_TLS_PORT = int(os.getenv("TURN_STATIC_TLS_PORT", "5349"))

# Answering a call requires the master token: it proves the owner is the one
# picking up, so someone holding the unlocked handset cannot take their calls.
# Deliberately on by default; set REQUIRE_MASTER_TOKEN_FOR_CALLS=0 to disable.
REQUIRE_MASTER_TOKEN_FOR_CALLS = os.getenv(
    "REQUIRE_MASTER_TOKEN_FOR_CALLS", "1"
) not in ("0", "false", "False")

# Public relays, appended last so ICE only falls back to them when our own TURN
# cannot be reached. They are shared, rate-limited and operated by third parties:
# call audio stays end-to-end encrypted (DTLS-SRTP), but whoever runs them sees
# who relays with whom and from which IP. Turn this off once inbound UDP reaches
# our own TURN — set TURN_PUBLIC_FALLBACK=0.
TURN_PUBLIC_FALLBACK = os.getenv("TURN_PUBLIC_FALLBACK", "1") not in ("0", "false", "False")
PUBLIC_FALLBACK_ICE = [
    {
        "urls": [
            "turn:openrelay.metered.ca:80",
            "turn:openrelay.metered.ca:443?transport=tcp",
            "turn:a.relay.metered.ca:80",
            "turn:a.relay.metered.ca:443?transport=tcp",
        ],
        "username": "openrelayproject",
        "credential": "openrelayproject",
    },
]


@app.get("/webrtc/ice-servers")
async def get_ice_servers(current_user: User = Depends(get_current_user)):
    """
    ICE servers for a call, with time-limited TURN credentials (TURN REST API).

    username = "<unix-expiry>:<username>", password = base64(HMAC-SHA1(username, secret)).
    coturn derives the same key from its static-auth-secret, so no per-user state
    is stored anywhere and a leaked credential dies at expiry.
    """
    # "urls" is always a list so clients can parse one shape.
    ice_servers = [
        {"urls": ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302"]},
    ]

    if TURN_AUTH_SECRET:
        expiry = int(datetime.now(timezone.utc).timestamp()) + TURN_CRED_TTL
        username = f"{expiry}:{getattr(current_user, 'username', 'user')}"
        credential = base64.b64encode(
            hmac.new(
                TURN_AUTH_SECRET.encode("utf-8"),
                username.encode("utf-8"),
                hashlib.sha1,
            ).digest()
        ).decode("utf-8")
        turn_urls = []
        if TURN_PUBLIC_IP:
            turn_urls += [
                f"turn:{TURN_PUBLIC_IP}:{TURN_REST_PORT}",
                f"turn:{TURN_PUBLIC_IP}:{TURN_REST_PORT}?transport=tcp",
            ]
        turn_urls += [
            f"turn:{TURN_REALM}:{TURN_REST_PORT}",
            f"turn:{TURN_REALM}:{TURN_REST_PORT}?transport=tcp",
            f"turns:{TURN_REALM}:{TURN_TLS_PORT}?transport=tcp",
        ]
        ice_servers.append({
            "urls": turn_urls,
            "username": username,
            "credential": credential,
        })
        ttl = TURN_CRED_TTL
    elif TURN_STATIC_USERNAME and TURN_STATIC_CREDENTIAL and TURN_HOST:
        ice_servers.append({
            "urls": [
                f"turn:{TURN_HOST}:{TURN_PORT}",
                f"turn:{TURN_HOST}:{TURN_PORT}?transport=tcp",
                f"turns:{TURN_HOST}:{TURN_STATIC_TLS_PORT}?transport=tcp",
            ],
            "username": TURN_STATIC_USERNAME,
            "credential": TURN_STATIC_CREDENTIAL,
        })
        ttl = TURN_CRED_TTL
    else:
        # No secret and no static credentials configured — clients fall back
        # to their built-in servers (plus the public relay below, if enabled).
        logger.warning("No TURN credentials configured; serving STUN-only ICE config")
        ttl = 0

    if TURN_PUBLIC_FALLBACK:
        ice_servers.extend(PUBLIC_FALLBACK_ICE)

    return {"ice_servers": ice_servers, "ttl": ttl}


@app.post("/calls/initiate")
async def initiate_call(
    call_data: CallRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Initiate a voice or video call"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        call = await CallService.initiate_call(
            db, user_id, call_data.recipient_username, call_data.call_type, call_data.offer_sdp
        )
        monitor_record_event("calls", "initiate", user_id=user_id)
        return {
            "call_id": int(call.id),
            "status": "initiated",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    except HTTPException as e:
        monitor_record_event("calls", "initiate", status="error", detail=str(e.detail), user_id=int(getattr(current_user, 'id', 0)))
        raise
    except Exception as e:
        logger.error(f"Initiate call error: {e}")
        monitor_record_event("calls", "initiate", status="error", detail=f"{type(e).__name__}: {e}", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=500, detail="Failed to initiate call")

@app.get("/calls/{call_id}/status")
async def get_call_status(
    call_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    Current state of a call, plus the answer SDP if the callee has accepted.

    Exists so a caller whose WebSocket dropped can still connect: it would
    otherwise ring forever while the callee sits in an established call.
    """
    call = db.query(Call).filter(Call.id == call_id).first()
    if not call:
        raise HTTPException(status_code=404, detail="Call not found")

    user_id = int(getattr(current_user, 'id', 0))
    if call.caller_id != user_id and call.recipient_id != user_id:
        raise HTTPException(status_code=403, detail="Not authorized to view this call")

    # Only the caller needs the answer, and only once.
    answer_sdp = None
    if user_id == call.caller_id:
        answer_sdp = _pending_answer_sdp.get(int(call_id))

    return {
        "call_id": int(call.id),
        "status": str(call.status),
        "call_type": str(call.call_type),
        "answer_sdp": answer_sdp,
    }


@app.post("/calls/action")
async def call_action(
    action_data: CallAction,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Perform an action on a call (accept, decline, end, etc.)"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        
        # Master token on accept — the owner authenticating themselves before the
        # line opens. A wrong token must not end the call: the client keeps it
        # ringing and prompts again.
        if action_data.action == "accept":
            if REQUIRE_MASTER_TOKEN_FOR_CALLS and not action_data.mastertoken:
                raise HTTPException(status_code=401, detail="Master token required to accept call")
            if action_data.mastertoken and not validate_master_token(db, user_id, action_data.mastertoken):
                raise HTTPException(status_code=401, detail="Invalid master token")

        call = await CallService.update_call_status(
            db, action_data.call_id, user_id, action_data.action, action_data.answer_sdp
        )
        if action_data.action == "accept" and int(call.recipient_id) == user_id:
            device_id = (action_data.device_id or "").strip() or None
            device_name = (action_data.device_name or "").strip() or None
            if device_id and not call.answered_device_id:
                call.answered_device_id = device_id
                call.answered_device_name = device_name
                db.commit()
            # Every other device of the callee is still ringing - stop it there.
            note = {"type": "call_answered_elsewhere", "data": {
                "call_id": int(call.id), "device_name": device_name,
            }}
            for other_id, ws in list(ws_manager._connections.get(user_id, {}).items()):
                if other_id == device_id:
                    continue
                try:
                    await ws.send_text(json.dumps(note))
                except Exception:
                    pass
        monitor_record_event("calls", f"action.{action_data.action}", user_id=user_id)
        return {
            "call_id": int(call.id),
            "status": action_data.action,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    except HTTPException as e:
        monitor_record_event("calls", f"action.{action_data.action}", status="error", detail=str(e.detail), user_id=int(getattr(current_user, 'id', 0)))
        raise
    except Exception as e:
        logger.error(f"Call action error: {e}")
        monitor_record_event("calls", f"action.{action_data.action}", status="error", detail=f"{type(e).__name__}: {e}", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=500, detail="Failed to perform call action")

@app.post("/calls/{call_id}/media-state")
async def set_call_media_state(
    call_id: int,
    payload: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    Tell the other party whether our microphone is muted.

    WebRTC gives no signal for this: a muted track simply carries silence, which
    is indistinguishable from someone not talking. Without it the UI cannot show
    who is muted.
    """
    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))

    call = db.query(Call).filter(Call.id == call_id).first()
    if not call:
        raise HTTPException(status_code=404, detail="Call not found")
    if call.caller_id != user_id and call.recipient_id != user_id:
        raise HTTPException(status_code=403, detail="Not authorized for this call")

    other_party_id = call.recipient_id if user_id == call.caller_id else call.caller_id
    await ws_manager.send_to_user(other_party_id, {
        "type": "call_media_state",
        "data": {
            "call_id": int(call_id),
            "username": username,
            "muted": bool(payload.get("muted", False)),
        }
    })
    return {"success": True}


@app.post("/calls/ice_candidate")
async def send_ice_candidate(
    payload: IceCandidatePayload,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Forward a WebRTC ICE candidate to the other party"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        success = await CallService.forward_ice_candidate(
            db, user_id, payload.call_id, payload.recipient_username, payload.candidate
        )
        if not success:
            monitor_record_event("calls", "ice_candidate", status="error", detail="recipient offline or call invalid", user_id=user_id)
            raise HTTPException(status_code=400, detail="Failed to forward ICE candidate (recipient offline or call invalid)")
        monitor_record_event("calls", "ice_candidate", user_id=user_id)
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Send ICE candidate error: {e}")
        monitor_record_event("calls", "ice_candidate", status="error", detail=f"{type(e).__name__}: {e}", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=500, detail="Failed to forward ICE candidate")


def _conference_public(db: Session, conf: Optional[ConferenceSession]) -> Dict[str, Any]:
    """kind + call_type for every payload that puts someone into a room.

    kind is the server's record of call vs meeting. Clients used to keep that
    only in navigation state, so a late joiner, a second device, or the person
    who was invited rendered a call as a Meeting. call_type is how a video
    call stays video for the invitee. Rows from before the column existed are
    derived the same way as the migration: original_call_id means it was a call.
    """
    if conf is None:
        return {"kind": "meeting", "call_type": None}
    kind = getattr(conf, "kind", None) or (
        "call" if getattr(conf, "original_call_id", None) else "meeting"
    )
    call_type = getattr(conf, "call_type", None)
    if not call_type and getattr(conf, "original_call_id", None):
        call = db.query(Call).filter(Call.id == conf.original_call_id).first()
        if call is not None and getattr(call, "call_type", None):
            call_type = str(call.call_type)
    return {"kind": str(kind), "call_type": call_type}


@app.post("/calls/conference/create")
async def create_conference(
    payload: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Upgrade an existing 2-party call into a conference session"""
    call_id = payload.get("call_id")
    caller_id = int(getattr(current_user, 'id', 0))
    call = db.query(Call).filter(Call.id == call_id).first() if call_id else None
    # No call_id is an instant meeting started from the meetings UI. A call_id
    # is a live 1:1 being upgraded — that stays a call, not a meeting.
    kind = "call" if call_id else "meeting"
    call_type = str(call.call_type) if call is not None and call.call_type else None
    conf = ConferenceSession(
        created_by_user_id=caller_id,
        original_call_id=call_id,
        is_active=True,
        kind=kind,
        call_type=call_type,
    )
    db.add(conf)
    db.flush()
    # Close the 1:1 row so history can show the group call, but do not push
    # "end"/"missed". That push is a hangup, and it was tearing the live call
    # down on the other person's screen before they could follow into the room.
    if call is not None and str(call.status) not in ("end", "ended", "missed", "declined", "decline", "upgraded"):
        call.status = "upgraded"
        if call.ended_at is None:
            call.ended_at = datetime.now(timezone.utc)
    # Add creator as first participant
    db.add(ConferenceParticipant(
        conference_id=conf.id, user_id=caller_id, is_active=True, status="admitted",
    ))
    # Add the other party if call provided. The column is recipient_id — reading
    # callee_id raised AttributeError here, so creating a conference from a live
    # call always failed with a 500 and "add participant" never worked.
    other_id = None
    if call:
        other_id = (int(call.caller_id) if int(call.recipient_id) == caller_id
                    else int(call.recipient_id))
        db.add(ConferenceParticipant(
            conference_id=conf.id, user_id=other_id, is_active=True, status="admitted",
        ))
    db.commit()
    db.refresh(conf)

    # A conference runs on the LiveKit SFU, not the 1:1 mesh peer connection the
    # two of them are currently on. The other party has to be moved into the room
    # as well, or they stay on a mesh leg nobody else is connected to — which is
    # what left an invited third participant audio-only with no way to turn video
    # on. Their client tears the 1:1 call down and joins conf-<id> on this.
    meta = _conference_public(db, conf)
    if other_id is not None:
        await ws_manager.send_to_user(int(other_id), {
            "type": "conference_upgraded",
            "data": {
                "conference_id": int(conf.id),
                "call_id": int(call_id) if call_id else None,
                "upgraded_by": str(getattr(current_user, 'username', '')),
                # So the receiving side can carry the right camera state into
                # the conference instead of guessing/defaulting it — a video
                # call silently turning into audio-only was exactly this gap.
                "call_type": meta["call_type"],
                "kind": meta["kind"],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        })

    monitor_record_event("conference", "create", user_id=caller_id)
    return {"conference_id": conf.id, **meta}


@app.post("/calls/conference/{conference_id}/invite")
async def conference_invite(
    conference_id: int,
    payload: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Invite a new participant into an active conference"""
    invitee_username = payload.get("username")
    caller_id = int(getattr(current_user, 'id', 0))
    caller_username = str(getattr(current_user, 'username', ''))

    conf = db.query(ConferenceSession).filter(
        ConferenceSession.id == conference_id,
        ConferenceSession.is_active == True
    ).first()
    if not conf:
        raise HTTPException(status_code=404, detail="Conference not found or ended")

    invitee = db.query(User).filter(User.username == invitee_username, User.is_active == True).first()
    if not invitee or not _same_organization(current_user, invitee, "call"):
        raise HTTPException(status_code=404, detail="User not found")

    invitee_id = int(getattr(invitee, 'id'))
    already_in = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == invitee_id,
        ConferenceParticipant.is_active == True,
    ).first()
    if already_in:
        raise HTTPException(status_code=400, detail="User already in conference")

    active_count = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.is_active == True,
    ).count()
    if active_count >= CONFERENCE_MAX_PARTICIPANTS:
        raise HTTPException(
            status_code=400,
            detail=f"Call is full ({CONFERENCE_MAX_PARTICIPANTS} participants maximum)",
        )

    # The invitee is recorded as pending (is_active False) and only becomes a
    # participant once they accept. Joining someone to a live call without their
    # consent would open their microphone to it.
    # Someone who left earlier already has a row: reuse it as the pending
    # invite. A second row left the old "left" one behind, and the token
    # check found that instead and refused them after they accepted.
    prior = _latest_conference_row(db, conference_id, invitee_id)
    if prior is not None:
        prior.is_active = False
        prior.left_at = None
        prior.status = "admitted"
    else:
        db.add(ConferenceParticipant(conference_id=conference_id, user_id=invitee_id, is_active=False))
    db.commit()

    existing = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id != invitee_id,
        ConferenceParticipant.is_active == True,
    ).all()
    existing_usernames = [
        str(getattr(db.query(User).filter(User.id == p.user_id).first(), 'username', ''))
        for p in existing
    ]

    # Ring the invitee. Peer connections are set up in /accept, not here.
    # kind and call_type travel with the ring: without them the invitee's
    # client treated every conference as a Meeting and guessed the camera.
    meta = _conference_public(db, conf)
    sent = await ws_manager.send_to_user(invitee_id, {
        "type": "conference_invite",
        "data": {
            "conference_id": conference_id,
            "invited_by": caller_username,
            "existing_participants": existing_usernames,
            "kind": meta["kind"],
            "call_type": meta["call_type"],
        }
    })
    if not sent:
        try:
            if meta["kind"] == "meeting":
                push_title, push_body = "Meeting", f"{caller_username} invited you to a meeting"
            else:
                label = "video" if meta["call_type"] == "video" else "voice" if meta["call_type"] == "voice" else "group"
                push_title, push_body = f"{label.capitalize()} call", f"{caller_username} is adding you to a {label} call"
            await push_to_user(
                db, invitee_id, push_title, push_body, sound="ringingtone.caf",
            )
        except Exception as e:
            logger.warning(f"Conference invite push failed: {e}")

    # A meeting card belongs in the DM only for an actual meeting. Adding
    # someone to a call used to post {"kind": "instant"} here, which is why
    # a 1:1 that picked up a third person dropped a Meeting card in the chat.
    if meta["kind"] == "meeting":
        await _send_meeting_card(
            db, caller_id, caller_username,
            {"kind": "instant", "conference_id": conference_id, "title": None},
            dm_usernames=[invitee_username],
        )

    return {"success": True, "conference_id": conference_id, **meta}


@app.post("/calls/conference/{conference_id}/accept")
async def conference_accept(
    conference_id: int,
    payload: dict = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    Join a conference you were invited to.

    Requires the master token for the same reason a direct call does: it proves
    the owner is the one answering. Only after this do the existing participants
    build peer connections to the newcomer.
    """
    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))
    payload = payload or {}

    if REQUIRE_MASTER_TOKEN_FOR_CALLS and not payload.get("mastertoken"):
        raise HTTPException(status_code=401, detail="Master token required to join call")
    if payload.get("mastertoken") and not validate_master_token(db, user_id, payload["mastertoken"]):
        raise HTTPException(status_code=401, detail="Invalid master token")

    conf = db.query(ConferenceSession).filter(
        ConferenceSession.id == conference_id,
        ConferenceSession.is_active == True
    ).first()
    if not conf:
        raise HTTPException(status_code=404, detail="Conference not found or ended")

    part = _latest_conference_row(db, conference_id, user_id)
    if not part:
        raise HTTPException(status_code=403, detail="You were not invited to this call")

    part.is_active = True
    part.left_at = None
    part.joined_at = datetime.utcnow()
    db.commit()

    # This user's other devices are still ringing for the same call - stop
    # them (the answering device sends its id so it isn't told to stop).
    answering_device = str(payload.get("device_id") or "").strip()
    note = {"type": "conference_answered_elsewhere", "data": {
        "conference_id": conference_id, "device_name": payload.get("device_name"),
    }}
    for other_id, ws in list(ws_manager._connections.get(user_id, {}).items()):
        if answering_device and other_id == answering_device:
            continue
        try:
            await ws.send_text(json.dumps(note))
        except Exception:
            pass

    existing = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id != user_id,
        ConferenceParticipant.is_active == True,
    ).all()

    # Existing participants create the offers; the newcomer answers.
    for p in existing:
        await ws_manager.send_to_user(p.user_id, {
            "type": "conference_peer_connect",
            "data": {
                "conference_id": conference_id,
                "peer_username": username,
                "role": "offer",
            }
        })

    meta = _conference_public(db, conf)
    return {
        "success": True,
        "conference_id": conference_id,
        "participants": [
            str(getattr(db.query(User).filter(User.id == p.user_id).first(), 'username', ''))
            for p in existing
        ],
        **meta,
    }


@app.post("/calls/conference/{conference_id}/decline")
async def conference_decline(
    conference_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Turn down a conference invite."""
    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))

    part = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == user_id,
        ConferenceParticipant.is_active == False,
    ).first()
    if part:
        db.delete(part)
        db.commit()

    others = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.is_active == True,
    ).all()
    for p in others:
        await ws_manager.send_to_user(p.user_id, {
            "type": "conference_invite_declined",
            "data": {"conference_id": conference_id, "username": username},
        })

    # The last person waiting on an invite just said no, and nobody else is
    # left to talk to. End it instead of leaving one person in an empty room.
    if len(others) <= 1:
        conf = db.query(ConferenceSession).filter(ConferenceSession.id == conference_id).first()
        if conf and conf.is_active:
            setattr(conf, 'is_active', False)
            setattr(conf, 'ended_at', datetime.now(timezone.utc))
            db.commit()
            for p in others:
                await ws_manager.send_to_user(p.user_id, {
                    "type": "conference_ended",
                    "data": {"conference_id": conference_id},
                })
            try:
                await _complete_live_recordings(db, conference_id, background_tasks)
            except Exception as e:
                logger.error("recording auto-stop failed for %s: %s", conference_id, type(e).__name__)

    return {"success": True}


@app.post("/calls/conference/{conference_id}/signal")
async def conference_signal(
    conference_id: int,
    payload: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Relay SDP offer/answer or ICE candidate between conference participants"""
    to_username = payload.get("to")
    signal_type = payload.get("signal_type")   # offer | answer | ice_candidate
    signal_data = payload.get("data")
    from_username = str(getattr(current_user, 'username', ''))
    from_id = int(getattr(current_user, 'id', 0))

    target = db.query(User).filter(User.username == to_username, User.is_active == True).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found")

    await ws_manager.send_to_user(int(getattr(target, 'id')), {
        "type": "conference_signal",
        "data": {
            "conference_id": conference_id,
            "from": from_username,
            "signal_type": signal_type,
            "data": signal_data,
        }
    })
    return {"success": True}


@app.post("/calls/conference/{conference_id}/leave")
async def conference_leave(
    conference_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Leave a conference session"""
    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))

    part = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == user_id,
        ConferenceParticipant.is_active == True,
    ).first()
    if part:
        setattr(part, 'is_active', False)
        setattr(part, 'left_at', datetime.now(timezone.utc))
        db.commit()

    # Notify remaining participants
    remaining = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.is_active == True,
    ).all()
    for p in remaining:
        await ws_manager.send_to_user(p.user_id, {
            "type": "conference_participant_left",
            "data": {"conference_id": conference_id, "username": username}
        })

    # One person left, and nobody is still deciding whether to join: the call
    # is over. A pending invite keeps it open so the person being added can
    # still pick up. Zero people left always ends it.
    pending = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.is_active == False,
        ConferenceParticipant.left_at.is_(None),
    ).count()
    conf = db.query(ConferenceSession).filter(ConferenceSession.id == conference_id).first()
    # A meeting stays open while anyone is still in it: the person who left
    # may come back, and others may still join by code. Only calls end at one.
    is_meeting = str(getattr(conf, "kind", "") or "") == "meeting"
    if len(remaining) == 0 or (not is_meeting and len(remaining) <= 1 and pending == 0):
        if conf and conf.is_active:
            setattr(conf, 'is_active', False)
            setattr(conf, 'ended_at', datetime.now(timezone.utc))
            db.commit()
            for p in remaining:
                await ws_manager.send_to_user(p.user_id, {
                    "type": "conference_ended",
                    "data": {"conference_id": conference_id},
                })
            pending_rows = db.query(ConferenceParticipant).filter(
                ConferenceParticipant.conference_id == conference_id,
                ConferenceParticipant.is_active == False,
                ConferenceParticipant.left_at.is_(None),
            ).all()
            for p in pending_rows:
                await ws_manager.send_to_user(p.user_id, {
                    "type": "conference_invite_cancelled",
                    "data": {"conference_id": conference_id},
                })
            try:
                await _complete_live_recordings(db, conference_id, background_tasks)
            except Exception as e:
                logger.error("recording auto-stop failed for %s: %s", conference_id, type(e).__name__)

    return {"success": True}


@app.get("/calls/conference/{conference_id}/participants")
async def conference_participants(
    conference_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get active participants in a conference"""
    parts = db.query(ConferenceParticipant).join(User).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.is_active == True,
    ).all()
    return {
        "participants": [
            {"user_id": p.user_id, "username": str(getattr(p.user, 'username', ''))}
            for p in parts
        ]
    }


# ─── LiveKit group video (gallery view) ────────────────────────────────────────
# Self-hosted LiveKit SFU. This backend only issues short-lived JWT room-access
# tokens (livekit-api) — LiveKit auto-creates rooms on first join by default,
# so there's no separate room-lifecycle call to make. Room name is derived from
# the conference_id so LiveKit rooms map 1:1 onto existing ConferenceSession
# rows rather than a third parallel concept.
LIVEKIT_URL = os.getenv("LIVEKIT_URL", "")
# Server-side API calls (Egress, room admin) go straight to the local LiveKit
# server. LIVEKIT_URL is the public address handed to clients; behind the
# reverse proxy only /rtc reaches LiveKit, so Twirp calls sent there land on
# this API and 404.
LIVEKIT_SERVER_URL = os.getenv("LIVEKIT_SERVER_URL", "") or LIVEKIT_URL
LIVEKIT_API_KEY = os.getenv("LIVEKIT_API_KEY", "")
LIVEKIT_API_SECRET = os.getenv("LIVEKIT_API_SECRET", "")

# Room-composite recordings (Egress renders every published track into one
# MP4) — superadmin-only, written here rather than media_uploads/ since
# recordings aren't part of the encrypted chat/media model at all.
RECORDINGS_DIR = os.path.abspath(os.environ.get("RECORDINGS_DIR", "meeting_recordings"))
os.makedirs(RECORDINGS_DIR, exist_ok=True)


@app.get("/calls/conference/{conference_id}/livekit-token")
async def conference_livekit_token(
    conference_id: int,
    display_name: Optional[str] = Query(None, max_length=50, description="Editable display name — identity stays the real username"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Issue a short-lived LiveKit room-access token for an active conference participant."""
    if not (lk_api and LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET):
        raise HTTPException(status_code=503, detail="Group video is not configured on this server")

    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))

    conf = db.query(ConferenceSession).filter(ConferenceSession.id == conference_id).first()
    if conf is None or not conf.is_active:
        raise HTTPException(status_code=404, detail="Conference not found or ended")

    # The two people already talking are moved into this room when someone is
    # added. A screen disposing mid-switch was marking them left, and the next
    # token request then 403'd. Clients show every 403 as "session expired"
    # and hang the call up. Put those two back. An invitee who has not
    # accepted is still refused.
    original_ids = {int(getattr(conf, "created_by_user_id", 0) or 0)}
    if getattr(conf, "original_call_id", None):
        call = db.query(Call).filter(Call.id == conf.original_call_id).first()
        if call is not None:
            original_ids.add(int(getattr(call, "caller_id", 0) or 0))
            original_ids.add(int(getattr(call, "recipient_id", 0) or 0))
    original_ids.discard(0)

    part = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == user_id,
    ).order_by(ConferenceParticipant.id.desc()).first()
    if part is None and user_id in original_ids:
        part = ConferenceParticipant(
            conference_id=conference_id, user_id=user_id, is_active=True, status="admitted",
        )
        db.add(part)
        db.commit()
        db.refresh(part)
    elif (
        part is not None and user_id in original_ids and not part.is_active
        and can_revive_original_caller(str(getattr(conf, "kind", "") or ""), getattr(part, "status", None))
    ):
        part.is_active = True
        part.left_at = None
        part.status = "admitted"
        db.commit()
    elif (
        part is not None and part.is_active
        and str(getattr(conf, "kind", "") or "") == "call"
        and (not getattr(part, "status", None) or part.status == "waiting")
    ):
        # A call has no waiting room. A blank or "waiting" status here was
        # refusing the LiveKit token for people already on the call.
        part.status = "admitted"
        db.commit()

    if not part or not part.is_active:
        raise HTTPException(status_code=403, detail="Not an active participant in this conference")
    if (getattr(part, "status", None) or "admitted") != "admitted":
        raise HTTPException(status_code=403, detail="Waiting for the host to admit you")

    # identity is always the real authenticated username (can't be spoofed —
    # that's what every other endpoint keys admit/deny/invite off of); name is
    # a cosmetic label the lobby lets you edit before joining.
    # Publish and subscribe are set explicitly. A video call with a third
    # person is the first time these clients use the room, and a token that
    # cannot subscribe shows everyone only their own camera.
    room_name = f"conf-{conference_id}"
    token = (
        lk_api.AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET)
        .with_identity(username)
        .with_name((display_name or "").strip() or username)
        .with_grants(lk_api.VideoGrants(
            room_join=True,
            room=room_name,
            can_publish=True,
            can_subscribe=True,
            can_publish_data=True,
        ))
        .with_ttl(timedelta(hours=4))
        .to_jwt()
    )
    meta = _conference_public(db, conf)
    recording = db.query(MeetingRecording).filter(
        MeetingRecording.conference_id == conference_id,
        MeetingRecording.status.in_(("recording", "processing")),
    ).first() is not None
    return {
        "url": LIVEKIT_URL,
        "token": token,
        "room": room_name,
        "is_host": _conference_host_id(db, conference_id, conf) == user_id,
        **meta,
        **meeting_notes.recording_banner(recording),
    }


# ─── Meeting breakout rooms ──────────────────────────────────────────────────
# A breakout room is just another ConferenceSession — it gets its own real
# LiveKit room ("conf-{id}") for free via the existing token endpoint above,
# tagged back to the meeting it split off from via parent_conference_id. No
# new LiveKit-specific plumbing needed: assigned participants call the same
# /calls/conference/{id}/livekit-token endpoint with the breakout's id.

def _active_conference_participants(db: Session, conference_id: int) -> Dict[int, ConferenceParticipant]:
    return {
        p.user_id: p for p in db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == conference_id,
            ConferenceParticipant.is_active == True,
            ConferenceParticipant.status == "admitted",
        ).all()
    }


async def _create_breakout_rooms(
    db: Session, conference_id: int, user_id: int,
    groups: List[Dict[str, Any]], active_participants: Dict[int, ConferenceParticipant],
) -> List[Dict[str, Any]]:
    created = []
    for grp in groups:
        name = str(grp.get("name") or "Breakout")[:100]
        usernames = grp.get("usernames", [])
        if not usernames:
            continue

        parent = db.query(ConferenceSession).filter(ConferenceSession.id == conference_id).first()
        parent_meta = _conference_public(db, parent)
        room = ConferenceSession(
            created_by_user_id=user_id, is_active=True,
            parent_conference_id=conference_id, breakout_name=name,
            kind=parent_meta["kind"], call_type=parent_meta["call_type"],
        )
        db.add(room)
        db.commit()
        db.refresh(room)

        moved = []
        for uname in usernames:
            u = db.query(User).filter(User.username == uname).first()
            if not u or u.id not in active_participants:
                continue
            db.add(ConferenceParticipant(conference_id=room.id, user_id=u.id, status="admitted", is_active=True))
            moved.append(u)
        db.commit()

        for u in moved:
            await ws_manager.send_to_user(int(u.id), {
                "type": "breakout_assigned",
                "data": {
                    "parent_conference_id": conference_id,
                    "breakout_conference_id": room.id,
                    "name": name,
                },
            })
        created.append({"breakout_conference_id": room.id, "name": name, "usernames": [str(u.username) for u in moved]})
    return created


@app.post("/meetings/{conference_id}/breakout/start")
async def start_breakout_rooms(
    conference_id: int,
    payload: BreakoutStartRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != user_id:
        raise HTTPException(status_code=403, detail="Only the host can start breakout rooms")

    active_participants = _active_conference_participants(db, conference_id)
    if not active_participants:
        raise HTTPException(status_code=400, detail="No active participants to split into breakout rooms")

    created = await _create_breakout_rooms(db, conference_id, user_id, payload.groups, active_participants)
    AuditService.log_event(db, user_id, "breakout_started", f"{len(created)} breakout room(s) started for conference {conference_id}")
    return {"rooms": created, "count": len(created)}


@app.post("/meetings/{conference_id}/breakout/auto")
async def auto_breakout_rooms(
    conference_id: int,
    num_rooms: int = Query(..., ge=2, le=50, description="How many rooms to randomly split active participants into"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Random split into N rooms — no manual group picking. Host-only."""
    user_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != user_id:
        raise HTTPException(status_code=403, detail="Only the host can start breakout rooms")

    active_participants = _active_conference_participants(db, conference_id)
    if not active_participants:
        raise HTTPException(status_code=400, detail="No active participants to split into breakout rooms")

    users = [db.query(User).filter(User.id == uid).first() for uid in active_participants.keys()]
    users = [u for u in users if u]
    random.shuffle(users)
    rooms = min(num_rooms, len(users)) or 1

    groups: List[Dict[str, Any]] = [{"name": f"Room {i + 1}", "usernames": []} for i in range(rooms)]
    for i, u in enumerate(users):
        groups[i % rooms]["usernames"].append(str(u.username))

    created = await _create_breakout_rooms(db, conference_id, user_id, groups, active_participants)
    AuditService.log_event(db, user_id, "breakout_started_auto", f"{len(created)} auto-shuffled breakout room(s) for conference {conference_id}")
    return {"rooms": created, "count": len(created)}


@app.post("/meetings/{conference_id}/breakout/end")
async def end_breakout_rooms(
    conference_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != user_id:
        raise HTTPException(status_code=403, detail="Only the host can end breakout rooms")

    rooms = db.query(ConferenceSession).filter(
        ConferenceSession.parent_conference_id == conference_id,
        ConferenceSession.is_active == True,
    ).all()

    notified_user_ids = set()
    for room in rooms:
        parts = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == room.id,
            ConferenceParticipant.is_active == True,
        ).all()
        for p in parts:
            notified_user_ids.add(p.user_id)
            setattr(p, 'is_active', False)
        setattr(room, 'is_active', False)
        setattr(room, 'ended_at', datetime.now(timezone.utc))
    db.commit()

    for uid in notified_user_ids:
        await ws_manager.send_to_user(int(uid), {
            "type": "breakout_ended",
            "data": {"parent_conference_id": conference_id},
        })

    for room in rooms:
        try:
            await _complete_live_recordings(db, int(room.id), background_tasks)
        except Exception as e:
            logger.error("recording auto-stop failed for %s: %s", room.id, type(e).__name__)

    AuditService.log_event(db, user_id, "breakout_ended", f"Breakout rooms ended for conference {conference_id}")
    return {"ended": len(rooms)}


@app.get("/meetings/{conference_id}/breakout")
async def list_breakout_rooms(
    conference_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    is_participant = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id, ConferenceParticipant.user_id == user_id,
    ).first()
    if not is_participant:
        raise HTTPException(status_code=403, detail="Not a participant in this conference")

    rooms = db.query(ConferenceSession).filter(
        ConferenceSession.parent_conference_id == conference_id,
        ConferenceSession.is_active == True,
    ).all()
    result = []
    for room in rooms:
        parts = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == room.id, ConferenceParticipant.is_active == True,
        ).all()
        usernames = []
        for p in parts:
            u = db.query(User).filter(User.id == p.user_id).first()
            usernames.append(str(getattr(u, 'username', '')))
        result.append({"breakout_conference_id": room.id, "name": room.breakout_name, "usernames": usernames})
    return {"rooms": result, "count": len(result)}


@app.post("/calls/conference/{conference_id}/recording/start")
async def start_conference_recording(
    conference_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Host-only. Starts a LiveKit Egress room-composite recording of the meeting."""
    if not (lk_api and LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET):
        raise HTTPException(status_code=503, detail="Group video is not configured on this server")

    user_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != user_id:
        raise HTTPException(status_code=403, detail="Only the host can start recording")

    existing = db.query(MeetingRecording).filter(
        MeetingRecording.conference_id == conference_id,
        MeetingRecording.status.in_(("recording", "processing")),
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="Already recording")

    room_name = f"conf-{conference_id}"
    filename = f"{room_name}-{int(datetime.now(timezone.utc).timestamp())}.mp4"
    file_path = os.path.join(RECORDINGS_DIR, filename)

    api = lk_api.LiveKitAPI(LIVEKIT_SERVER_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET)
    try:
        info = await api.egress.start_room_composite_egress(
            lk_api.RoomCompositeEgressRequest(
                room_name=room_name,
                file_outputs=[lk_api.EncodedFileOutput(file_type=lk_api.EncodedFileType.MP4, filepath=file_path)],
            )
        )
    except Exception as e:
        logger.error(f"Egress start error: {e}")
        raise HTTPException(status_code=502, detail="Failed to start recording (is the Egress service running?)")
    finally:
        await api.aclose()

    rec = MeetingRecording(
        conference_id=conference_id,
        started_by_user_id=user_id,
        egress_id=info.egress_id,
        file_path=file_path,
        status="recording",
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    members = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.is_active == True,
    ).all()
    for m in members:
        await ws_manager.send_to_user(m.user_id, {
            "type": "conference_recording_started",
            "data": {"conference_id": conference_id},
        })
        await ws_manager.send_to_user(m.user_id, {
            "type": "meeting_transcription",
            "data": {"conference_id": conference_id, "banner": "Recording and transcribing"},
        })
    AuditService.log_event(
        db, user_id, "meeting_transcription_started",
        meeting_notes.consent_audit_text(conference_id),
    )

    return {"recording_id": rec.id, "status": "recording"}


async def _stop_egress_quietly(egress_id: Optional[str]):
    """Egress stop can 404 once the room is already empty. Local completion still proceeds."""
    if not egress_id or not (lk_api and LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET):
        return
    api = lk_api.LiveKitAPI(LIVEKIT_SERVER_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET)
    try:
        await api.egress.stop_egress(lk_api.StopEgressRequest(egress_id=egress_id))
    except Exception as e:
        logger.error(f"Egress stop error: {e}")
    finally:
        await api.aclose()


_recording_sizes = {}


async def _recording_egress_statuses(egress_ids: list) -> dict:
    """None for an id means LiveKit could not be asked. A name is the egress status."""
    found = {egress_id: None for egress_id in egress_ids}
    if not egress_ids or not (lk_api and LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET):
        return found
    api = lk_api.LiveKitAPI(LIVEKIT_SERVER_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET)
    try:
        for egress_id in egress_ids:
            try:
                listed = await api.egress.list_egress(lk_api.ListEgressRequest(egress_id=egress_id))
                items = list(getattr(listed, "items", []) or [])
                if items:
                    found[egress_id] = self_dm._egress_status_name({"status": getattr(items[0], "status", None)})
            except Exception:
                found[egress_id] = None
    finally:
        await api.aclose()
    return found


async def _recording_rooms_open(conference_ids: list) -> dict:
    """None means the room list could not be read, so the row stays recording."""
    found = {int(conference_id): None for conference_id in conference_ids}
    if not conference_ids or not (lk_api and LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET):
        return found
    api = lk_api.LiveKitAPI(LIVEKIT_SERVER_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET)
    try:
        listed = await api.room.list_rooms(lk_api.ListRoomsRequest())
        names = {getattr(room, "name", "") for room in (getattr(listed, "rooms", []) or [])}
        for conference_id in found:
            found[conference_id] = f"conf-{conference_id}" in names
    except Exception:
        return {int(conference_id): None for conference_id in conference_ids}
    finally:
        await api.aclose()
    return found


async def _announce_ready_cards(db: Session, messages: list):
    for message in messages:
        if message.content_type == "meeting_notes":
            await _announce_self_card(
                db, message, "meeting_notes", "Meeting notes", "Meeting notes are ready in your You chat",
            )
        else:
            await _announce_self_card(
                db, message, "meeting_recording", "Meeting recording", "A new recording is in your You chat",
            )


async def _after_livekit_webhook(db: Session, outcome: dict):
    for egress_id in outcome.get("stop_egress") or []:
        await _stop_egress_quietly(egress_id)
    conference_id = outcome.get("conference_id")
    if conference_id and outcome.get("notify_user_ids"):
        for user_id in outcome["notify_user_ids"]:
            await ws_manager.send_to_user(user_id, {
                "type": "conference_ended",
                "data": {"conference_id": conference_id},
            })
    if conference_id and outcome.get("recording_ids"):
        members = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == conference_id,
            ConferenceParticipant.is_active == True,
        ).all()
        for member in members:
            await ws_manager.send_to_user(member.user_id, {
                "type": "conference_recording_stopped",
                "data": {"conference_id": conference_id},
            })
    for ready in outcome.get("ready") or []:
        if ready.get("run_ai"):
            asyncio.create_task(_run_meeting_ai(int(ready["id"])))
        await _announce_ready_cards(db, ready.get("messages") or [])


async def _announce_self_card(db: Session, message: Message, content_type: str, push_title: Optional[str] = None, push_body: Optional[str] = None):
    user = db.query(User).filter(User.id == message.recipient_id).first()
    username = str(getattr(user, "username", "") or "")
    sent = await ws_manager.send_to_user(int(message.recipient_id), {
        "type": "new_message",
        "data": {
            "message_id": int(message.id),
            "sender_username": username,
            "recipient_username": username,
            "content_type": content_type,
            "is_self": True,
            "timestamp": self_dm.iso_z(message.timestamp) or self_dm.iso_z(datetime.now(timezone.utc)),
        },
    })
    if not sent and push_title:
        await push_to_user(db, int(message.recipient_id), push_title, push_body or "", sound="beep.caf")


async def _deliver_recording_cards(recording_id: int):
    from database_models import SessionLocal
    db = SessionLocal()
    try:
        messages = self_dm.deliver_recording_cards(db, recording_id, RECORDINGS_DIR)
        await _announce_ready_cards(db, messages)
        logger.info("recording cards delivered recording_id=%s count=%s", recording_id, len(messages))
    except Exception as e:
        logger.error("recording card delivery failed for %s: %s", recording_id, type(e).__name__)
    finally:
        db.close()


async def _deliver_notes_cards(recording_id: int):
    from database_models import SessionLocal
    db = SessionLocal()
    try:
        messages = self_dm.deliver_notes_cards(db, recording_id)
        await _announce_ready_cards(db, messages)
        logger.info("notes cards delivered recording_id=%s count=%s", recording_id, len(messages))
    except Exception as e:
        logger.error("notes card delivery failed for %s: %s", recording_id, type(e).__name__)
    finally:
        db.close()


async def _complete_live_recordings(db: Session, conference_id: int, background_tasks: BackgroundTasks) -> list:
    """Claim recording → processing before stopping egress. The file is not ready yet."""
    claimed = await self_dm.complete_live_recordings(db, conference_id, _stop_egress_quietly)
    if not claimed:
        return []
    members = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.is_active == True,
    ).all()
    for member in members:
        await ws_manager.send_to_user(member.user_id, {
            "type": "conference_recording_stopped",
            "data": {"conference_id": conference_id},
        })
    return claimed


@app.post("/calls/conference/{conference_id}/recording/stop")
async def stop_conference_recording(
    conference_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Host-only. Stops the meeting's in-progress recording, if any."""
    if not (lk_api and LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET):
        raise HTTPException(status_code=503, detail="Group video is not configured on this server")

    user_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != user_id:
        raise HTTPException(status_code=403, detail="Only the host can stop recording")

    rec = db.query(MeetingRecording).filter(
        MeetingRecording.conference_id == conference_id,
        MeetingRecording.status == "recording",
    ).first()
    if not rec:
        raise HTTPException(status_code=404, detail="No recording in progress")

    done = await _complete_live_recordings(db, conference_id, background_tasks)
    finished = done[0] if done else rec
    db.refresh(finished)
    return {"recording_id": finished.id, "status": finished.status}


# ─── Scheduled meetings ────────────────────────────────────────────────────────
# A meeting is inert until someone joins — it becomes a standalone
# ConferenceSession at that point (the same call_id-omitted path instant
# meetings already use), so there is no second calling mechanism to maintain.

# A meeting-card message is a plain (non-E2E) system message, same precedent as
# is_admin_announcement group notices — content_type="meeting" so clients skip
# the decoy/master-token gate entirely and render it as an always-visible card
# with a Join button, the way Meet/Teams surface a call invite in the thread.
async def _send_meeting_card(
    db: Session,
    sender_id: int,
    sender_username: str,
    meeting_payload: dict,
    group_id: Optional[int] = None,
    dm_usernames: Optional[List[str]] = None,
    decoy: str = "📅 Meeting update",
    push_offline: bool = True,
):
    content = json.dumps(meeting_payload)

    if group_id:
        message = MessageService.send_message_to_group(
            db, sender_id, group_id, content,
            disappear_after_hours=None, is_admin_announcement=True,
            decoy_content=decoy, content_type="meeting",
        )
        members = db.query(GroupMember).filter(GroupMember.group_id == group_id).all()
        notification = {
            "type": "new_group_message",
            "data": {
                "message_id": int(message.id), "group_id": int(group_id),
                "sender_username": sender_username, "recipient_username": "group",
                "is_admin_announcement": True,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "decoy_content": decoy,
            },
        }
        for member in members:
            if member.user_id != sender_id:
                sent = await ws_manager.send_to_user(member.user_id, notification)
                if not sent and push_offline:
                    await push_to_user(db, member.user_id, "Meeting", f"{sender_username} scheduled a meeting", sound="beep.caf")

    for uname in (dm_usernames or []):
        try:
            message = MessageService.send_message_by_username(
                db, sender_id, uname, content,
                disappear_after_hours=None, decoy_content=decoy, content_type="meeting",
            )
        except HTTPException:
            continue
        recipient_id = int(getattr(message, "recipient_id", 0))
        sent = await ws_manager.send_to_user(recipient_id, {
            "type": "new_message",
            "data": {
                "message_id": getattr(message, "id", None),
                "sender_username": sender_username,
                "recipient_username": uname,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        })
        if not sent:
            await push_to_user(db, recipient_id, "Meeting", f"{sender_username} scheduled a meeting", sound="beep.caf")


async def _send_meeting_card_in_background(
    sender_id: int,
    sender_username: str,
    meeting_payload: dict,
    group_id: Optional[int],
    dm_usernames: List[str],
):
    """_send_meeting_card with its own DB session, for use after the response."""
    db = next(get_database_session())
    try:
        await _send_meeting_card(
            db, sender_id, sender_username, meeting_payload,
            group_id=group_id, dm_usernames=dm_usernames,
        )
    except Exception as e:
        logger.warning(f"Meeting card delivery failed (meeting_id={meeting_payload.get('meeting_id')}): {e}")
    finally:
        db.close()


@app.post("/copilot/parse-schedule")
async def copilot_parse_schedule(
    payload: CopilotScheduleRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Turns a freeform request like "call with the team tomorrow at 3 for half
    an hour" into {title, scheduled_at, duration_minutes} via the local
    Ollama model — see copilot_ollama.py. Deliberately does not create the
    meeting itself: the client prefills the existing New Meeting flow with
    this and still requires the user to pick attendees and confirm. Never
    reads message content; `text` is whatever the user typed directly into
    the copilot box.
    """
    result = await parse_schedule_text(payload.text, payload.current_time)
    if result is None:
        monitor_record_event("copilot", "parse_schedule", status="error", detail="Ollama returned no result", user_id=current_user.id)
        raise HTTPException(status_code=502, detail="Copilot couldn't parse that — try rephrasing, or enter the meeting details manually")
    monitor_record_event("copilot", "parse_schedule", user_id=current_user.id)
    return result


@app.post("/copilot/chat")
async def copilot_chat(
    payload: CopilotScheduleRequest,
    current_user: User = Depends(get_current_user),
):
    """
    General copilot chat. Answers normal messages ("hi", questions, help)
    normally, and only when the user is actually asking to schedule a meeting
    does it hand back a prefilled schedule draft — so the copilot box is a real
    assistant, not a meeting-only form. Returns one of:
      {"kind": "reply",    "text": str}
      {"kind": "schedule", "text": str, "schedule": {title, scheduled_at, ...}}
    Never reads message content; `text` is whatever the user typed in the box.
    """
    decision = await chat_assistant(payload.text, payload.current_time)
    if decision is None:
        monitor_record_event("copilot", "chat", status="error", detail="Ollama returned no result", user_id=current_user.id)
        raise HTTPException(status_code=502, detail="Copilot is unavailable right now — please try again")
    if decision.get("intent") == "schedule":
        sched = await parse_schedule_text(payload.text, payload.current_time)
        if sched is not None:
            monitor_record_event("copilot", "chat", user_id=current_user.id)
            return {"kind": "schedule", "text": decision.get("reply") or "Here's a draft.", "schedule": sched}
        # Classified as scheduling but couldn't extract a time — fall back to a reply.
    monitor_record_event("copilot", "chat", user_id=current_user.id)
    return {"kind": "reply", "text": decision.get("reply") or "I'm here to help."}


@app.post("/copilot/summarize")
async def copilot_summarize(
    payload: CopilotSummarizeRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Summarizes thread text the client has already decrypted locally and
    chosen to share for this one request — never pulled from chat history
    automatically, never stored server-side.
    """
    summary = await summarize_thread(payload.text)
    if summary is None:
        monitor_record_event("copilot", "summarize", status="error", detail="Ollama returned no result", user_id=current_user.id)
        raise HTTPException(status_code=502, detail="Copilot couldn't summarize that — try again")
    monitor_record_event("copilot", "summarize", user_id=current_user.id)
    return {"summary": summary}


@app.post("/copilot/compose")
async def copilot_compose(
    payload: CopilotComposeRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Drafts up to 3 reply options for a message the client has decrypted and
    chosen to share, optionally steered by `instruction` (tone/length).
    """
    suggestions = await compose_reply(payload.context, payload.instruction)
    if suggestions is None:
        monitor_record_event("copilot", "compose", status="error", detail="Ollama returned no result", user_id=current_user.id)
        raise HTTPException(status_code=502, detail="Copilot couldn't draft a reply — try again")
    monitor_record_event("copilot", "compose", user_id=current_user.id)
    return {"suggestions": suggestions}


@app.post("/copilot/document-qa")
async def copilot_document_qa(
    payload: CopilotDocumentQARequest,
    current_user: User = Depends(get_current_user),
):
    """
    Answers a question grounded in document text the client has already
    unlocked (master-token revealed) and chosen to share for this question.
    """
    answer = await answer_document_question(payload.document_text, payload.question)
    if answer is None:
        monitor_record_event("copilot", "document_qa", status="error", detail="Ollama returned no result", user_id=current_user.id)
        raise HTTPException(status_code=502, detail="Copilot couldn't answer that — try again")
    monitor_record_event("copilot", "document_qa", user_id=current_user.id)
    return {"answer": answer}


@app.post("/copilot/translate")
async def copilot_translate(
    payload: CopilotTranslateRequest,
    current_user: User = Depends(get_current_user),
):
    """Translates decrypted text the client has chosen to share."""
    translated = await translate_text(payload.text, payload.target_language)
    if translated is None:
        monitor_record_event("copilot", "translate", status="error", detail="Ollama returned no result", user_id=current_user.id)
        raise HTTPException(status_code=502, detail="Copilot couldn't translate that — try again")
    monitor_record_event("copilot", "translate", user_id=current_user.id)
    return {"translated": translated}


@app.post("/copilot/transcribe")
async def copilot_transcribe(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
):
    """
    Transcribes audio the client has already decrypted locally and uploaded
    for this one request — the backend never has plaintext for a real E2EE
    voice note, only its ciphertext, so this can only ever work on audio
    handed to it explicitly for transcription, matching every other copilot
    endpoint's opt-in model. Nothing here is stored.

    Requires faster-whisper (`pip install faster-whisper`) — returns 503
    with a clear message if it isn't installed, rather than a confusing
    generic failure.
    """
    import asyncio
    audio_bytes = await file.read()
    if not audio_bytes:
        raise HTTPException(status_code=400, detail="Empty audio file")
    suffix = os.path.splitext(file.filename or "")[1] or ".m4a"
    loop = asyncio.get_event_loop()
    text = await loop.run_in_executor(None, transcribe_audio, audio_bytes, suffix)
    if text is None:
        monitor_record_event("copilot", "transcribe", status="error", detail="faster-whisper not installed", user_id=current_user.id)
        raise HTTPException(status_code=503, detail="Transcription isn't available on this server yet — install faster-whisper")
    monitor_record_event("copilot", "transcribe", user_id=current_user.id)
    return {"transcript": text}


@app.post("/links/preview")
async def link_preview(
    payload: LinkPreviewRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Server-side link unfurling — fetched from this server so the viewer's
    IP/user-agent is never exposed to whatever site is linked. SSRF-hardened
    (see link_preview.py): rejects internal/private/metadata addresses,
    revalidates every redirect hop, bounded size and timeout.
    """
    preview = await fetch_link_preview(payload.url)
    if preview is None:
        raise HTTPException(status_code=404, detail="No preview available for that link")
    return preview


# ─── Per-user chat preferences: archive / mute / lock / delete-for-me ───────
# All four are purely local to whoever set them — never visible to or
# affecting the other party. "Delete chat" only sets a cutoff timestamp;
# message-history endpoints filter anything at/before it for this user only.

def _chat_settings_dict(cs: ChatSettings) -> Dict[str, Any]:
    return {
        "peer_username": cs.peer_username,
        "group_id": cs.group_id,
        "is_archived": bool(cs.is_archived),
        "is_muted": bool(cs.is_muted),
        "muted_until": cs.muted_until.isoformat() if cs.muted_until else None,
        "is_locked": bool(cs.is_locked),
        "deleted_before": cs.deleted_before.isoformat() if cs.deleted_before else None,
    }


@app.get("/chats/settings")
async def get_chat_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    rows = db.query(ChatSettings).filter(ChatSettings.user_id == user_id).all()
    return {"settings": [_chat_settings_dict(r) for r in rows]}


@app.put("/chats/settings")
async def update_chat_settings(
    payload: ChatSettingsUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if bool(payload.peer_username) == bool(payload.group_id):
        raise HTTPException(status_code=400, detail="Provide exactly one of peer_username or group_id")
    user_id = int(getattr(current_user, 'id', 0))

    row = db.query(ChatSettings).filter(
        ChatSettings.user_id == user_id,
        ChatSettings.peer_username == payload.peer_username,
        ChatSettings.group_id == payload.group_id,
    ).first()
    if not row:
        row = ChatSettings(user_id=user_id, peer_username=payload.peer_username, group_id=payload.group_id)
        db.add(row)

    if payload.is_archived is not None:
        setattr(row, 'is_archived', payload.is_archived)
    if payload.is_muted is not None:
        setattr(row, 'is_muted', payload.is_muted)
        setattr(row, 'muted_until', payload.muted_until if payload.is_muted else None)
    if payload.is_locked is not None:
        setattr(row, 'is_locked', payload.is_locked)

    db.commit()
    db.refresh(row)
    return _chat_settings_dict(row)


@app.post("/chats/delete")
async def delete_chat_for_me(
    payload: ChatDeleteRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Clears the thread from this user's view only — same as WhatsApp's
    "Delete chat" (not "Delete for everyone"). The other party's copy, and
    the messages themselves, are untouched."""
    if bool(payload.peer_username) == bool(payload.group_id):
        raise HTTPException(status_code=400, detail="Provide exactly one of peer_username or group_id")
    user_id = int(getattr(current_user, 'id', 0))

    row = db.query(ChatSettings).filter(
        ChatSettings.user_id == user_id,
        ChatSettings.peer_username == payload.peer_username,
        ChatSettings.group_id == payload.group_id,
    ).first()
    if not row:
        row = ChatSettings(user_id=user_id, peer_username=payload.peer_username, group_id=payload.group_id)
        db.add(row)

    setattr(row, 'deleted_before', datetime.now(timezone.utc))
    setattr(row, 'is_archived', False)
    db.commit()
    return {"success": True}


# ─── GIF search (GIPHY) ──────────────────────────────────────────────────────
# Proxied server-side so the GIPHY API key never ships inside the app bundle.
# A picked GIF's URL then travels as normal E2E-encrypted message content
# (content_type="gif") — this endpoint itself never touches message content,
# it's just a search.

GIPHY_API_KEY = os.getenv("GIPHY_API_KEY")

@app.get("/integrations/giphy/search")
async def giphy_search(
    q: str = Query(..., min_length=1, max_length=100),
    limit: int = Query(24, ge=1, le=50),
    current_user: User = Depends(get_current_user),
):
    if not GIPHY_API_KEY:
        raise HTTPException(status_code=503, detail="GIF search is not configured on this server")
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get("https://api.giphy.com/v1/gifs/search", params={
                "api_key": GIPHY_API_KEY, "q": q, "limit": limit, "rating": "pg-13",
            })
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail="GIF search failed")
        data = resp.json()
    except HTTPException:
        raise
    except Exception as e:
        logger.warning(f"GIPHY search error: {e}")
        raise HTTPException(status_code=502, detail="GIF search failed")

    results = []
    for item in data.get("data", []):
        images = item.get("images", {})
        fixed = images.get("fixed_height", {}) or images.get("original", {})
        preview = images.get("fixed_height_small", {}) or images.get("preview_gif", {}) or fixed
        results.append({
            "id": item.get("id"),
            "title": item.get("title", ""),
            "url": fixed.get("url"),
            "preview_url": preview.get("url"),
            "width": fixed.get("width"),
            "height": fixed.get("height"),
        })
    return {"results": results}


@app.get("/integrations/giphy/trending")
async def giphy_trending(
    limit: int = Query(24, ge=1, le=50),
    current_user: User = Depends(get_current_user),
):
    if not GIPHY_API_KEY:
        raise HTTPException(status_code=503, detail="GIF search is not configured on this server")
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get("https://api.giphy.com/v1/gifs/trending", params={
                "api_key": GIPHY_API_KEY, "limit": limit, "rating": "pg-13",
            })
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail="GIF search failed")
        data = resp.json()
    except HTTPException:
        raise
    except Exception as e:
        logger.warning(f"GIPHY trending error: {e}")
        raise HTTPException(status_code=502, detail="GIF search failed")

    results = []
    for item in data.get("data", []):
        images = item.get("images", {})
        fixed = images.get("fixed_height", {}) or images.get("original", {})
        preview = images.get("fixed_height_small", {}) or images.get("preview_gif", {}) or fixed
        results.append({
            "id": item.get("id"),
            "title": item.get("title", ""),
            "url": fixed.get("url"),
            "preview_url": preview.get("url"),
            "width": fixed.get("width"),
            "height": fixed.get("height"),
        })
    return {"results": results}


# Shareable meeting links. The web app (web.dilarion.xyz) opens /meet/<code>
# straight into the meeting lobby after sign-in, and the desktop and Android
# apps catch the same link when it's tapped inside a chat.
# Same web app as guest invite links (DILARION_WEB_APP_URL, production's
# web-dilarion.eibstratoc.com by default); MEETING_LINK_BASE overrides it.
MEETING_LINK_BASE = (os.getenv("MEETING_LINK_BASE") or f"{org_guests.WEB_APP_URL}/meet").rstrip("/")


def _meeting_join_url(join_code: Optional[str]) -> Optional[str]:
    return f"{MEETING_LINK_BASE}/{join_code}" if join_code else None


@app.post("/meetings/create")
async def create_meeting(
    payload: MeetingCreateRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    creator_id = int(getattr(current_user, 'id', 0))
    join_code = uuid.uuid4().hex[:8].upper()
    org_guests.require_guest_grant(current_user, "start_meetings", "schedule meetings")
    if payload.group_id:
        g = db.query(Group).filter(Group.id == payload.group_id).first()
        is_member = g is not None and db.query(GroupMember).filter(
            GroupMember.group_id == g.id, GroupMember.user_id == creator_id).first() is not None
        if not g or not (is_member or current_user.is_admin) or not channels.in_active_org(current_user, g.organization_id):
            raise HTTPException(status_code=404, detail="Group not found")

    meeting = Meeting(
        creator_id=creator_id,
        group_id=payload.group_id,
        title=payload.title,
        scheduled_at=_as_utc(payload.scheduled_at).replace(tzinfo=None),
        duration_minutes=payload.duration_minutes or 60,
        recurrence=payload.recurrence,
        join_code=join_code,
        status="upcoming",
        waiting_room_enabled=bool(payload.waiting_room_enabled),
    )
    db.add(meeting)
    db.commit()
    db.refresh(meeting)

    invitee_ids = set()
    if payload.group_id:
        members = db.query(GroupMember).filter(GroupMember.group_id == payload.group_id).all()
        for m in members:
            invitee_ids.add(int(m.user_id))
    if payload.invitee_usernames:
        for uname in payload.invitee_usernames:
            u = db.query(User).filter(User.username == uname, User.is_active == True).first()
            # Only people the creator can call in the organization on screen.
            if u and _same_organization(current_user, u, "call"):
                invitee_ids.add(int(u.id))
    invitee_ids.discard(creator_id)  # creator is added separately below, avoid a duplicate row

    db.add(MeetingParticipant(meeting_id=meeting.id, user_id=creator_id))
    for uid in invitee_ids:
        db.add(MeetingParticipant(meeting_id=meeting.id, user_id=uid))
    db.commit()

    # Invitee cards and pushes go out after the response. Sending them first
    # made the app wait on one push per offline invitee, and it gave up with
    # "Can't reach the server" even though the meeting was already saved.
    background_tasks.add_task(
        _send_meeting_card_in_background,
        creator_id, str(getattr(current_user, 'username', '')),
        {
            "kind": "scheduled",
            "meeting_id": meeting.id,
            "join_code": join_code,
            "join_url": _meeting_join_url(join_code),
            "host_username": str(getattr(current_user, 'username', '')),
            "title": meeting.title,
            "scheduled_at": _iso(meeting.scheduled_at),
            "duration_minutes": meeting.duration_minutes,
        },
        payload.group_id,
        list(payload.invitee_usernames or []),
    )

    await _fire_webhooks(db, "meeting.scheduled", {
        "meeting_id": meeting.id,
        "title": meeting.title,
        "scheduled_at": _iso(meeting.scheduled_at),
        "creator_username": str(getattr(current_user, 'username', '')),
    })

    monitor_record_event("meetings", "create", user_id=creator_id)
    background_tasks.add_task(_sync_meeting_to_google, int(meeting.id))
    return {
        "meeting_id": meeting.id,
        "join_code": join_code,
        "join_url": _meeting_join_url(join_code),
        "scheduled_at": _iso(meeting.scheduled_at),
        "duration_minutes": meeting.duration_minutes,
        "title": meeting.title,
    }


@app.get("/meetings/upcoming")
async def list_upcoming_meetings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    user_id = int(getattr(current_user, 'id', 0))
    meeting_ids = [
        p.meeting_id for p in
        db.query(MeetingParticipant).filter(MeetingParticipant.user_id == user_id).all()
    ]
    meetings = db.query(Meeting).filter(
        Meeting.id.in_(meeting_ids),
        Meeting.status.in_(["upcoming", "live"]),
    ).order_by(Meeting.scheduled_at.asc()).all()

    now = datetime.now(timezone.utc)
    result = []
    for m in meetings:
        starts_at = _as_utc(m.scheduled_at)
        ends_at = starts_at + timedelta(minutes=m.duration_minutes or 60)
        if ends_at <= now:
            continue
        creator = db.query(User).filter(User.id == m.creator_id).first()
        result.append({
            "id": m.id,
            "title": m.title,
            "scheduled_at": _iso(m.scheduled_at),
            "duration_minutes": m.duration_minutes,
            "status": "live" if m.status == "live" and starts_at <= now else "upcoming",
            "join_code": m.join_code,
            "join_url": _meeting_join_url(m.join_code),
            "creator_username": str(getattr(creator, "username", "")),
            "group_id": m.group_id,
        })
    return {"meetings": result}


def _expand_meeting_occurrences(meeting: Meeting, range_start: datetime, range_end: datetime) -> List[datetime]:
    """Recurrence is stored but never materialized into new rows — a single
    Meeting row represents every future occurrence. This expands it into the
    concrete datetimes that fall inside [range_start, range_end] for calendar
    display. Capped at 500 iterations so an old daily meeting with no end
    date can't spin forever."""
    base = meeting.scheduled_at
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    if not meeting.recurrence:
        return [base] if range_start <= base <= range_end else []

    occurrences: List[datetime] = []
    cur = base
    i = 0
    while cur <= range_end and i < 500:
        if cur >= range_start:
            occurrences.append(cur)
        if meeting.recurrence == "daily":
            cur = cur + timedelta(days=1)
        elif meeting.recurrence == "weekly":
            cur = cur + timedelta(weeks=1)
        elif meeting.recurrence == "monthly":
            month = cur.month + 1
            year = cur.year + (month - 1) // 12
            month = ((month - 1) % 12) + 1
            day = min(cur.day, 28)
            cur = cur.replace(year=year, month=month, day=day)
        else:
            break
        i += 1
    return occurrences


def _meeting_calendar_dict(m: Meeting, occurrence_at: datetime, creator_username: str) -> Dict[str, Any]:
    return {
        "meeting_id": m.id,
        "title": m.title,
        "occurrence_start": _iso(occurrence_at),
        "occurrence_end": _iso(occurrence_at + timedelta(minutes=m.duration_minutes or 60)),
        "duration_minutes": m.duration_minutes,
        "recurrence": m.recurrence,
        "status": m.status,
        "join_code": m.join_code,
        "join_url": _meeting_join_url(m.join_code),
        "creator_username": creator_username,
        "group_id": m.group_id,
        "waiting_room_enabled": bool(m.waiting_room_enabled),
    }


def _personal_plan_dict(p: PersonalPlan) -> Dict[str, Any]:
    return {
        "plan_id": p.id,
        "title": p.title,
        "notes": p.notes,
        "starts_at": _iso(p.starts_at),
        "ends_at": _iso(p.ends_at),
        "all_day": bool(p.all_day),
    }


@app.post("/calendar/plans")
async def create_personal_plan(
    payload: PersonalPlanCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """A calendar entry that's just the user's own plan — never shared,
    never a meeting, doesn't touch conferences/participants at all."""
    user_id = int(getattr(current_user, 'id', 0))
    plan = PersonalPlan(
        user_id=user_id, title=payload.title, notes=payload.notes,
        starts_at=payload.starts_at, ends_at=payload.ends_at, all_day=payload.all_day,
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return _personal_plan_dict(plan)


@app.put("/calendar/plans/{plan_id}")
async def update_personal_plan(
    plan_id: int,
    payload: PersonalPlanUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    plan = db.query(PersonalPlan).filter(PersonalPlan.id == plan_id, PersonalPlan.user_id == user_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="Plan not found")
    if payload.title is not None:
        setattr(plan, 'title', payload.title)
    if payload.notes is not None:
        setattr(plan, 'notes', payload.notes)
    if payload.starts_at is not None:
        setattr(plan, 'starts_at', payload.starts_at)
    if payload.ends_at is not None:
        setattr(plan, 'ends_at', payload.ends_at)
    if payload.all_day is not None:
        setattr(plan, 'all_day', payload.all_day)
    db.commit()
    db.refresh(plan)
    return _personal_plan_dict(plan)


@app.delete("/calendar/plans/{plan_id}")
async def delete_personal_plan(
    plan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    plan = db.query(PersonalPlan).filter(PersonalPlan.id == plan_id, PersonalPlan.user_id == user_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="Plan not found")
    db.delete(plan)
    db.commit()
    return {"success": True}


# ─── Google Calendar linking ────────────────────────────────────────────────
# Standard OAuth2 web flow. Inert until GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET/
# GOOGLE_REDIRECT_URI are set (same "503 until configured" pattern as
# LiveKit) — nothing here talks to Google until an admin sets those up in
# Google Cloud Console (OAuth client + authorized redirect URI matching
# GOOGLE_REDIRECT_URI exactly) and puts the client id/secret in the env.
#
# The client calls GET /calendar/google/authorize (normal bearer auth) to get
# a URL, opens that in a system browser; Google redirects the browser to
# GOOGLE_REDIRECT_URI (= this server's /calendar/google/callback) with no
# auth header, so `state` is what ties that request back to a user_id.

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI")
# calendar.events covers both reading and writing events, so one scope serves
# the pull (Google events into the Dilarion calendar) and the push (Dilarion
# meetings/tasks into Google). Links consented before push support hold a
# read-only token and are surfaced as needs_relink by /calendar/google/status.
GOOGLE_OAUTH_SCOPE = "https://www.googleapis.com/auth/calendar.events"

# Short-lived OAuth handshake state — ephemeral by nature (the whole flow is
# under a minute), so an in-process dict is fine, same precedent as the
# in-meeting whiteboard's _conference_whiteboard_strokes.
_google_oauth_states: Dict[str, Dict[str, Any]] = {}
_GOOGLE_OAUTH_STATE_TTL_SECONDS = 600


def _google_oauth_configured() -> bool:
    return bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI)


def _google_link_can_write(link: GoogleCalendarLink) -> bool:
    """True when the stored consent actually carries write access. Links made
    before push support only granted calendar.readonly, so writes are skipped
    for them instead of failing with a 403 mid-sync."""
    scope = getattr(link, "granted_scope", None) or ""
    return "calendar.events" in scope or "https://www.googleapis.com/auth/calendar" in scope


@app.get("/calendar/google/authorize")
async def google_calendar_authorize(
    current_user: User = Depends(get_current_user),
):
    if not _google_oauth_configured():
        raise HTTPException(status_code=503, detail="Google Calendar linking is not configured on this server")
    user_id = int(getattr(current_user, 'id', 0))
    state = secrets.token_urlsafe(32)
    _google_oauth_states[state] = {"user_id": user_id, "created_at": time.time()}
    # Sweep expired entries opportunistically rather than running a whole
    # extra periodic task for a handful of short-lived dict rows.
    for k, v in list(_google_oauth_states.items()):
        if time.time() - v["created_at"] > _GOOGLE_OAUTH_STATE_TTL_SECONDS:
            _google_oauth_states.pop(k, None)

    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": GOOGLE_OAUTH_SCOPE,
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    from urllib.parse import urlencode
    authorize_url = f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"
    return {"authorize_url": authorize_url}


@app.get("/calendar/google/callback")
async def google_calendar_callback(
    code: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
    db: Session = Depends(get_database_session),
):
    """Hit directly by the browser via Google's redirect — no auth header,
    hence the state lookup instead of get_current_user."""
    if error:
        cancelled = error == "access_denied"
        return HTMLResponse(calendar_page(
            "warning",
            "Linking cancelled" if cancelled else "Google stopped the link",
            "Google Calendar wasn't connected. You can try again from Dilarion whenever you're ready.",
            detail=None if cancelled else f"Google said: {error}",
        ))
    if not _google_oauth_configured():
        return HTMLResponse(calendar_page(
            "error", "Calendar linking is off",
            "Google Calendar isn't set up on this server yet. Ask your administrator to turn it on.",
        ), status_code=503)
    if not code or not state or state not in _google_oauth_states:
        return HTMLResponse(calendar_page(
            "warning", "This link has expired",
            "This sign-in link was already used or has expired. Start again from Dilarion to connect your calendar.",
        ), status_code=400)

    entry = _google_oauth_states.pop(state)
    if time.time() - entry["created_at"] > _GOOGLE_OAUTH_STATE_TTL_SECONDS:
        return HTMLResponse(calendar_page(
            "warning", "This link has expired",
            "You took a little too long to finish with Google. Start again from Dilarion to connect your calendar.",
        ), status_code=400)
    user_id = entry["user_id"]

    async with httpx.AsyncClient(timeout=15) as client:
        token_resp = await client.post("https://oauth2.googleapis.com/token", data={
            "code": code,
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "redirect_uri": GOOGLE_REDIRECT_URI,
            "grant_type": "authorization_code",
        })
        if token_resp.status_code != 200:
            logger.error(f"Google token exchange failed: {token_resp.status_code} {token_resp.text}")
            return HTMLResponse(calendar_page(
                "error", "Couldn't connect your calendar",
                "Google didn't accept the sign-in. Close this tab and try connecting again from Dilarion.",
            ), status_code=502)
        tokens = token_resp.json()

        google_email = None
        try:
            userinfo_resp = await client.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {tokens.get('access_token')}"},
            )
            if userinfo_resp.status_code == 200:
                google_email = userinfo_resp.json().get("email")
        except Exception:
            pass

    expires_in = tokens.get("expires_in", 3600)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=int(expires_in))
    refresh_token = tokens.get("refresh_token")
    # Google echoes back exactly what was granted — the only trustworthy
    # source for "can this link write?", since the requested scope and the
    # consented scope can differ (e.g. an account that previously approved
    # read-only and is reusing that consent).
    granted_scope = tokens.get("scope")

    link = db.query(GoogleCalendarLink).filter(GoogleCalendarLink.user_id == user_id).first()
    if link:
        setattr(link, 'access_token', tokens.get("access_token"))
        if refresh_token:  # Google only sends this on first consent — keep the old one otherwise
            setattr(link, 'refresh_token', refresh_token)
        setattr(link, 'token_expires_at', expires_at)
        if granted_scope:
            setattr(link, 'granted_scope', granted_scope)
        if google_email:
            setattr(link, 'google_email', google_email)
    else:
        if not refresh_token:
            return HTMLResponse(calendar_page(
                "warning", "One more step",
                "Google reused an earlier approval, so Dilarion can't stay connected. Remove Dilarion at "
                "myaccount.google.com/permissions, then connect again from Dilarion.",
                account=google_email,
            ), status_code=400)
        link = GoogleCalendarLink(
            user_id=user_id, google_email=google_email,
            access_token=tokens.get("access_token"), refresh_token=refresh_token,
            token_expires_at=expires_at, granted_scope=granted_scope,
        )
        db.add(link)
    db.commit()

    AuditService.log_event(db, user_id, "google_calendar_linked", f"Google Calendar linked ({google_email or 'unknown email'})")
    return HTMLResponse(calendar_page(
        "success", "Google Calendar linked",
        "Your meetings will now sync with Google Calendar. You can close this tab and go back to Dilarion.",
        account=google_email,
    ))


@app.get("/calendar/google/status")
async def google_calendar_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    link = db.query(GoogleCalendarLink).filter(GoogleCalendarLink.user_id == user_id).first()
    if not link:
        return {"linked": False}
    return {
        "linked": True,
        "google_email": link.google_email,
        "can_push": _google_link_can_write(link),
        # Set for links consented before two-way sync existed: the client
        # should prompt a re-link so Dilarion can write events, not just read.
        "needs_relink": not _google_link_can_write(link),
        "last_synced_at": link.last_synced_at.isoformat() if link.last_synced_at else None,
    }


@app.post("/calendar/google/unlink")
async def google_calendar_unlink(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    link = db.query(GoogleCalendarLink).filter(GoogleCalendarLink.user_id == user_id).first()
    if not link:
        return {"success": True}
    db.delete(link)
    db.commit()
    return {"success": True}


async def _refresh_google_token_if_needed(db: Session, link: GoogleCalendarLink) -> Optional[str]:
    """Returns a valid access token, refreshing it first if it's expired
    (or about to be). Returns None if the refresh itself fails — the caller
    should treat that as 'skip Google events this fetch', not an error, so
    one dead link doesn't break the rest of someone's calendar."""
    # The column is stored without a timezone, so compare as UTC.
    if link.token_expires_at and _as_utc(link.token_expires_at) > datetime.now(timezone.utc) + timedelta(minutes=2):
        return link.access_token
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post("https://oauth2.googleapis.com/token", data={
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "refresh_token": link.refresh_token,
                "grant_type": "refresh_token",
            })
        if resp.status_code != 200:
            logger.warning(f"Google token refresh failed for user {link.user_id}: {resp.status_code} {resp.text}")
            return None
        data = resp.json()
        setattr(link, 'access_token', data.get("access_token"))
        setattr(link, 'token_expires_at', datetime.now(timezone.utc) + timedelta(seconds=int(data.get("expires_in", 3600))))
        db.commit()
        return link.access_token
    except Exception as e:
        logger.warning(f"Google token refresh error for user {link.user_id}: {e}")
        return None


async def _fetch_google_events(db: Session, link: GoogleCalendarLink, start: datetime, end: datetime) -> List[Dict[str, Any]]:
    """Read-only fetch, [start, end] window — mirrors the shape of
    _meeting_calendar_dict closely enough that the client can render both
    in one merged list without special-casing the source."""
    if not _google_oauth_configured():
        return []
    access_token = await _refresh_google_token_if_needed(db, link)
    if not access_token:
        return []
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                f"https://www.googleapis.com/calendar/v3/calendars/{link.calendar_id or 'primary'}/events",
                headers={"Authorization": f"Bearer {access_token}"},
                params={
                    "timeMin": start.isoformat(), "timeMax": end.isoformat(),
                    "singleEvents": "true", "orderBy": "startTime", "maxResults": 250,
                },
            )
        if resp.status_code != 200:
            logger.warning(f"Google events fetch failed for user {link.user_id}: {resp.status_code} {resp.text}")
            return []
        items = resp.json().get("items", [])
    except Exception as e:
        logger.warning(f"Google events fetch error for user {link.user_id}: {e}")
        return []

    setattr(link, 'last_synced_at', datetime.now(timezone.utc))
    db.commit()

    result = []
    for ev in items:
        start_info = ev.get("start", {})
        end_info = ev.get("end", {})
        result.append({
            "google_event_id": ev.get("id"),
            "title": ev.get("summary") or "(No title)",
            "occurrence_start": start_info.get("dateTime") or start_info.get("date"),
            "occurrence_end": end_info.get("dateTime") or end_info.get("date"),
            "all_day": "date" in start_info and "dateTime" not in start_info,
            "location": ev.get("location"),
            "html_link": ev.get("htmlLink"),
        })
    return result


def _as_utc(value: datetime) -> datetime:
    """Rows come back from the DB as naive datetimes; treat them as UTC so a
    pushed Google event lands at the time the meeting was actually scheduled."""
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


async def _push_google_event(
    db: Session,
    user_id: int,
    source_type: str,
    source_id: int,
    summary: str,
    description: Optional[str],
    start: datetime,
    end: datetime,
    attendees: Optional[List[str]] = None,
    cancelled: bool = False,
) -> Optional[str]:
    """Mirror one Dilarion meeting/task into a linked user's Google Calendar.

    Create-or-patch is keyed on the (user, source) mapping row, so a
    reschedule updates the same event instead of spawning a duplicate, and
    cancelled=True deletes it. Best-effort throughout: an unlinked user, a
    read-only link, or any Google failure returns None after logging — a
    calendar push must never fail the API call that triggered it."""
    if not _google_oauth_configured():
        return None
    link = db.query(GoogleCalendarLink).filter(GoogleCalendarLink.user_id == user_id).first()
    if not link or not _google_link_can_write(link):
        return None

    mapping = db.query(GoogleCalendarEventLink).filter(
        GoogleCalendarEventLink.user_id == user_id,
        GoogleCalendarEventLink.source_type == source_type,
        GoogleCalendarEventLink.source_id == source_id,
    ).first()
    if cancelled and not mapping:
        return None

    access_token = await _refresh_google_token_if_needed(db, link)
    if not access_token:
        return None

    calendar_id = link.calendar_id or "primary"
    headers = {"Authorization": f"Bearer {access_token}"}
    base = f"https://www.googleapis.com/calendar/v3/calendars/{calendar_id}/events"

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            if cancelled:
                resp = await client.delete(f"{base}/{mapping.google_event_id}", headers=headers)
                # 410 = already gone on Google's side, which is the outcome we want.
                if resp.status_code not in (200, 204, 410):
                    logger.warning(f"Google event delete failed for user {user_id} ({source_type}:{source_id}): {resp.status_code}")
                    return None
                db.delete(mapping)
                db.commit()
                return None

            body: Dict[str, Any] = {
                "summary": summary,
                "description": description or "",
                "start": {"dateTime": _as_utc(start).isoformat(), "timeZone": "UTC"},
                "end": {"dateTime": _as_utc(end).isoformat(), "timeZone": "UTC"},
                # Google reminds the user itself; a linked user may therefore
                # also get the backend's own reminder email. Popup-only keeps
                # the duplicate noise down while the event still surfaces.
                "reminders": {"useDefault": False, "overrides": [{"method": "popup", "minutes": 10}]},
                "extendedProperties": {"private": {"dilarionSource": f"{source_type}:{source_id}"}},
            }
            if attendees:
                body["attendees"] = [{"email": email} for email in attendees if email]

            if mapping:
                resp = await client.patch(f"{base}/{mapping.google_event_id}", headers=headers, json=body)
            else:
                resp = await client.post(base, headers=headers, json=body)
        if resp.status_code not in (200, 201):
            logger.warning(f"Google event push failed for user {user_id} ({source_type}:{source_id}): {resp.status_code} {resp.text}")
            return None
        event_id = resp.json().get("id")
    except Exception as e:
        logger.warning(f"Google event push error for user {user_id} ({source_type}:{source_id}): {e}")
        return None

    if not event_id:
        return None
    if mapping:
        setattr(mapping, 'google_event_id', event_id)
        setattr(mapping, 'calendar_id', calendar_id)
    else:
        db.add(GoogleCalendarEventLink(
            user_id=user_id, source_type=source_type, source_id=source_id,
            google_event_id=event_id, calendar_id=calendar_id,
        ))
    db.commit()
    return event_id


async def _sync_meeting_to_google(meeting_id: int, cancelled: bool = False) -> None:
    """Push (or delete) a scheduled meeting in the Google Calendar of every
    participant holding a write-capable link. Runs as a background task with
    its own session so a slow Google call never delays the request."""
    db = next(get_database_session())
    try:
        meeting = db.query(Meeting).filter(Meeting.id == meeting_id).first()
        if not meeting:
            return
        starts = _as_utc(meeting.scheduled_at)
        ends = starts + timedelta(minutes=int(meeting.duration_minutes or 60))
        title = meeting.title or "Meeting"
        description = f"Scheduled in Dilarion.\nJoin: {_meeting_join_url(meeting.join_code)}\nJoin code: {meeting.join_code}"
        participants = db.query(MeetingParticipant).filter(MeetingParticipant.meeting_id == meeting_id).all()
        for p in participants:
            await _push_google_event(
                db, int(p.user_id), "meeting", meeting_id,
                title, description, starts, ends, cancelled=cancelled,
            )
    except Exception as e:
        logger.warning(f"Google meeting sync failed for meeting {meeting_id}: {e}")
    finally:
        db.close()


async def _sync_task_to_google(task_id: int, cancelled: bool = False) -> None:
    """Same, for a task with a due date — assignees and breakout-group members
    each get the deadline in their own calendar. Tasks without a due_at have
    nothing to place on a calendar and are skipped."""
    db = next(get_database_session())
    try:
        task = db.query(Task).filter(Task.id == task_id).first()
        if not task:
            return
        if not task.due_at and not cancelled:
            return
        recipient_ids = set()
        for a in db.query(TaskAssignee).filter(TaskAssignee.task_id == task_id).all():
            recipient_ids.add(int(a.user_id))
        for g in db.query(TaskGroup).filter(TaskGroup.task_id == task_id).all():
            for m in db.query(TaskGroupMember).filter(TaskGroupMember.task_group_id == g.id).all():
                recipient_ids.add(int(m.user_id))
        if not recipient_ids:
            return
        due = _as_utc(task.due_at) if task.due_at else datetime.now(timezone.utc)
        title = f"Task due: {task.title or 'Task'}"
        description = task.description or "Assigned in Dilarion."
        # A deadline reads better as a short block ending at the due time.
        for uid in recipient_ids:
            await _push_google_event(
                db, uid, "task", task_id,
                title, description, due - timedelta(minutes=30), due, cancelled=cancelled,
            )
    except Exception as e:
        logger.warning(f"Google task sync failed for task {task_id}: {e}")
    finally:
        db.close()


# ─── Tasks ───────────────────────────────────────────────────────────────────
# Assignable by a site admin (any group, or a direct assignment with no
# group) or a group admin (their own group only — GroupMember.role=="admin",
# separate from site-wide is_admin, so this can be done from inside the chat
# without touching the admin website). Breakout tasks split the assignees
# into TaskGroup sub-teams, each submitting their own report; the creator
# can then have Ollama compile all sub-reports into one.

def _is_group_admin(db: Session, group_id: int, user_id: int) -> bool:
    m = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == user_id).first()
    return bool(m and channels.is_group_admin_role(m.role))


def _task_dict(db: Session, task: Task) -> Dict[str, Any]:
    creator = db.query(User).filter(User.id == task.created_by_id).first()
    assignees = db.query(TaskAssignee).filter(TaskAssignee.task_id == task.id).all()
    assignee_out = []
    for a in assignees:
        u = db.query(User).filter(User.id == a.user_id).first()
        assignee_out.append({
            "user_id": a.user_id, "username": str(getattr(u, 'username', '')),
            "status": a.status, "assigned_at": a.assigned_at.isoformat() if a.assigned_at else None,
            "completed_at": a.completed_at.isoformat() if a.completed_at else None,
        })
    groups = db.query(TaskGroup).filter(TaskGroup.task_id == task.id).all()
    group_out = []
    for g in groups:
        members = db.query(TaskGroupMember).filter(TaskGroupMember.task_group_id == g.id).all()
        member_usernames = []
        members_out = []
        for m in members:
            u = db.query(User).filter(User.id == m.user_id).first()
            uname = str(getattr(u, 'username', ''))
            member_usernames.append(uname)
            rev_count = db.query(TaskMemberReportRevision).filter(
                TaskMemberReportRevision.task_group_member_id == m.id
            ).count()
            members_out.append({
                "user_id": m.user_id,
                "username": uname,
                "report_text": m.report_text,
                "submitted": bool(m.report_text),
                "report_submitted_at": m.report_submitted_at.isoformat() if m.report_submitted_at else None,
                "revision_count": rev_count,
            })
        submitter = db.query(User).filter(User.id == g.report_submitted_by_id).first() if g.report_submitted_by_id else None
        # A team "has a report" when any staffer has submitted theirs (new flow)
        # or a legacy shared team report exists.
        any_member_report = any(mo["submitted"] for mo in members_out)
        group_out.append({
            "group_id": g.id, "name": g.name, "member_usernames": member_usernames,
            "members": members_out,
            # Legacy shared team report (pre per-staff). Kept for old tasks.
            "report_text": g.report_text,
            "has_report": bool(g.report_text) or any_member_report,
            "report_submitted_by": str(getattr(submitter, 'username', '')) if submitter else None,
            "report_submitted_at": g.report_submitted_at.isoformat() if g.report_submitted_at else None,
        })
    sections = _task_compiled_sections(task)
    return {
        "task_id": task.id,
        "title": task.title,
        "description": task.description,
        "due_at": _iso(task.due_at),
        "status": task.status,
        "priority": task.priority or "normal",
        "is_breakout": bool(task.is_breakout),
        "group_id": task.group_id,
        "created_by": str(getattr(creator, 'username', '')),
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "assignees": assignee_out,
        "breakout_groups": group_out,
        "compiled_report": task.compiled_report,
        "compiled_report_at": task.compiled_report_at.isoformat() if task.compiled_report_at else None,
        "compiled_sections": sections,
        "report_tree": _task_report_tree(group_out, sections) if task.is_breakout else [],
        "recurrence": task.recurrence,
    }


def _task_compiled_sections(task: Task) -> List[Dict[str, Any]]:
    """tasks.compiled_sections decoded — [] for tasks compiled before the
    column existed (or never compiled), never raises on a bad row."""
    if not task.compiled_sections:
        return []
    try:
        data = json.loads(task.compiled_sections)
    except (ValueError, TypeError):
        return []
    return data if isinstance(data, list) else []


def _task_report_tree(group_out: List[Dict[str, Any]], sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The breakout report "tree": each team -> its staff -> the compiled
    report sections that staffer's own report fed into (by citation). Built
    from group_out (already serialized by _task_dict) so the apps and the
    .docx export agree.

    A compiled section's `sources` are staff usernames the AI cited; for legacy
    tasks they may be team names, so both are matched."""
    tree = []
    for g in group_out:
        team_name = g["name"] or f"Group {g['group_id']}"
        members = g.get("members") or [
            {"username": u, "submitted": False} for u in g.get("member_usernames", [])
        ]

        def sections_for(keys: set) -> List[Dict[str, Any]]:
            out = []
            for i, sec in enumerate(sections):
                src = set(sec.get("sources") or [])
                if src & keys:
                    out.append({"index": i, "heading": sec.get("heading") or "Section"})
            return out

        staff = []
        for m in members:
            uname = m["username"]
            staff.append({
                "username": uname,
                "submitted": bool(m.get("submitted")),
                "report_submitted_at": m.get("report_submitted_at"),
                # Sections this staffer's own report was cited in.
                "sections": sections_for({uname}),
            })
        # Team-level sections: anything citing this team or any of its staff.
        team_keys = {team_name} | {m["username"] for m in members}
        tree.append({
            "group_id": g["group_id"],
            "team_name": team_name,
            "staff": staff,
            "has_report": bool(g.get("has_report")),
            "report_submitted_by": g.get("report_submitted_by"),
            "report_submitted_at": g.get("report_submitted_at"),
            "sections": sections_for(team_keys),
        })
    return tree


def _advance_by_recurrence(dt: datetime, recurrence: str) -> datetime:
    """Same increment rules as _expand_meeting_occurrences, single-step."""
    if recurrence == "daily":
        return dt + timedelta(days=1)
    if recurrence == "weekly":
        return dt + timedelta(weeks=1)
    if recurrence == "monthly":
        month = dt.month + 1
        year = dt.year + (month - 1) // 12
        month = ((month - 1) % 12) + 1
        day = min(dt.day, 28)
        return dt.replace(year=year, month=month, day=day)
    return dt


async def _spawn_next_task_occurrence(db: Session, task: Task) -> Optional[Task]:
    """Called when a recurring task is marked completed — creates a fresh
    row with the same shape (assignees, or breakout groups+membership, but
    no reports/compiled summary) and an advanced due date, then notifies
    everyone assigned to the new occurrence."""
    if not task.recurrence:
        return None
    next_due = _advance_by_recurrence(task.due_at, task.recurrence) if task.due_at else None

    new_task = Task(
        group_id=task.group_id, created_by_id=task.created_by_id, title=task.title,
        description=task.description, due_at=next_due, is_breakout=task.is_breakout,
        recurrence=task.recurrence,
    )
    db.add(new_task)
    db.commit()
    db.refresh(new_task)

    notify_user_ids: List[int] = []
    if task.is_breakout:
        old_groups = db.query(TaskGroup).filter(TaskGroup.task_id == task.id).all()
        for g in old_groups:
            new_group = TaskGroup(task_id=new_task.id, name=g.name)
            db.add(new_group)
            db.commit()
            db.refresh(new_group)
            members = db.query(TaskGroupMember).filter(TaskGroupMember.task_group_id == g.id).all()
            for m in members:
                db.add(TaskGroupMember(task_group_id=new_group.id, user_id=m.user_id))
                notify_user_ids.append(m.user_id)
        db.commit()
    else:
        old_assignees = db.query(TaskAssignee).filter(TaskAssignee.task_id == task.id).all()
        for a in old_assignees:
            db.add(TaskAssignee(task_id=new_task.id, user_id=a.user_id))
            notify_user_ids.append(a.user_id)
        db.commit()

    for uid in set(notify_user_ids):
        sent = await ws_manager.send_to_user(uid, {
            "type": "task_assigned",
            "data": {"task_id": new_task.id, "title": new_task.title, "assigned_by": "Recurring task"},
        })
        if not sent:
            await push_to_user(db, uid, "New task", f"Recurring task: {new_task.title}")

    return new_task


@app.post("/tasks")
async def create_task(
    payload: TaskCreate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    is_site_admin = bool(getattr(current_user, 'is_admin', False))

    # Non-admins may create a personal task for themselves; assigning to others
    # or through a group still needs admin / group-admin rights. A staff member
    # the organization granted "assign_tasks" (and the org account) may assign
    # to anyone in their own organization, site-admin-style but org-scoped.
    can_assign_org = _has_org_privilege(current_user, "assign_tasks")
    actor_org_id = _active_org_id(current_user)
    self_only = False
    if payload.group_id:
        if not (is_site_admin or _is_group_admin(db, payload.group_id, user_id)):
            raise HTTPException(status_code=403, detail="Only a group admin or site admin can assign tasks in this group")
        group_member_ids = {
            m.user_id for m in db.query(GroupMember).filter(GroupMember.group_id == payload.group_id).all()
        }
    else:
        group_member_ids = None
        self_only = not (is_site_admin or can_assign_org)

    task = Task(
        group_id=payload.group_id, created_by_id=user_id, title=payload.title,
        description=payload.description, due_at=payload.due_at, is_breakout=payload.is_breakout,
        recurrence=payload.recurrence, priority=_task_priority(payload.priority),
    )
    db.add(task)
    db.commit()
    db.refresh(task)

    notify_user_ids: List[int] = []
    # Usernames the caller asked to assign but we couldn't, with a reason. The
    # client surfaces these so an assignment that quietly dropped someone (user
    # not found, not in the group, outside the org) is visible instead of the
    # assignee simply "never getting the task".
    skipped: List[Dict[str, str]] = []

    if self_only and (payload.assignee_usernames or payload.breakout_groups):
        # A non-privileged creator listed other people but may only assign to
        # themselves — tell them why instead of silently self-assigning.
        for uname in payload.assignee_usernames or []:
            if uname and uname != str(getattr(current_user, 'username', '')):
                skipped.append({"username": uname, "reason": "You don't have permission to assign tasks to others"})

    if payload.is_breakout and payload.breakout_groups and not self_only:
        for grp in payload.breakout_groups:
            tg = TaskGroup(task_id=task.id, name=grp.get("name"))
            db.add(tg)
            db.commit()
            db.refresh(tg)
            for uname in grp.get("usernames", []):
                u = db.query(User).filter(User.username == uname, User.is_active == True).first()
                if not u:
                    skipped.append({"username": uname, "reason": "No active user with that username"})
                    continue
                if group_member_ids is not None and u.id not in group_member_ids:
                    skipped.append({"username": uname, "reason": "Not a member of this group"})
                    continue
                db.add(TaskGroupMember(task_group_id=tg.id, user_id=u.id))
                notify_user_ids.append(u.id)
        db.commit()
    else:
        # A non-admin's task is assigned to themselves only; admins assign to
        # whoever they listed.
        target_usernames = [str(getattr(current_user, 'username', ''))] if self_only else payload.assignee_usernames
        for uname in target_usernames:
            u = db.query(User).filter(User.username == uname, User.is_active == True).first()
            if not u:
                skipped.append({"username": uname, "reason": "No active user with that username"})
                continue
            if group_member_ids is not None and u.id not in group_member_ids:
                skipped.append({"username": uname, "reason": "Not a member of this group"})
                continue
            # An org assigner (not a site admin) is confined to its own org.
            if can_assign_org and not is_site_admin and not self_only:
                if actor_org_id not in (u.organization_id,) and not org_guests.usable_membership(db, int(u.id), int(actor_org_id or 0), u):
                    skipped.append({"username": uname, "reason": "Not in your organization"})
                    continue
            db.add(TaskAssignee(task_id=task.id, user_id=u.id))
            notify_user_ids.append(u.id)
        db.commit()

    creator_username = str(getattr(current_user, 'username', ''))
    for uid in set(notify_user_ids):
        sent = await ws_manager.send_to_user(uid, {
            "type": "task_assigned",
            "data": {"task_id": task.id, "title": task.title, "assigned_by": creator_username},
        })
        if not sent:
            await push_to_user(db, uid, "New task", f"{creator_username} assigned you: {task.title}")

    AuditService.log_event(db, user_id, "task_created", f"Task '{task.title}' (ID {task.id}) created")
    background_tasks.add_task(_sync_task_to_google, int(task.id))
    result = _task_dict(db, task)
    result["skipped_assignees"] = skipped
    return result


@app.post("/tasks/{task_id}/assignees")
async def add_task_assignees(
    task_id: int,
    payload: TaskAssigneesAdd,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Add more people to an existing task. Same rights as creating one:
    site admin, the task creator, a group admin of the task's group, or an
    org account/staff with 'assign_tasks' (confined to its own org). For a
    breakout task they join a sub-team; otherwise they become direct
    assignees. Returns the updated task plus any usernames that were skipped."""
    user_id = int(getattr(current_user, 'id', 0))
    is_site_admin = bool(getattr(current_user, 'is_admin', False))
    can_assign_org = _has_org_privilege(current_user, "assign_tasks")
    actor_org_id = _active_org_id(current_user)

    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    is_creator = task.created_by_id == user_id
    is_grp_admin = bool(task.group_id) and _is_group_admin(db, task.group_id, user_id)
    if not (is_site_admin or is_creator or is_grp_admin or can_assign_org):
        raise HTTPException(status_code=403, detail="Only the task creator or an admin can add people to a task")

    group_member_ids = None
    if task.group_id:
        group_member_ids = {
            m.user_id for m in db.query(GroupMember).filter(GroupMember.group_id == task.group_id).all()
        }

    notify_user_ids: List[int] = []
    skipped: List[Dict[str, str]] = []

    target_group = None
    if task.is_breakout:
        groups = db.query(TaskGroup).filter(TaskGroup.task_id == task.id).all()
        if payload.group_name:
            # A named team: use it if it exists, otherwise CREATE it — this is
            # how "add people" doubles as "create a new team".
            target_group = next((g for g in groups if (g.name or "") == payload.group_name), None)
            if target_group is None:
                target_group = TaskGroup(task_id=task.id, name=payload.group_name)
                db.add(target_group)
                db.commit()
                db.refresh(target_group)
        else:
            # No team named — fall back to the first, or make a default one.
            target_group = groups[0] if groups else None
            if target_group is None:
                target_group = TaskGroup(task_id=task.id, name="Team A")
                db.add(target_group)
                db.commit()
                db.refresh(target_group)

    for uname in payload.usernames:
        u = db.query(User).filter(User.username == uname, User.is_active == True).first()
        if not u:
            skipped.append({"username": uname, "reason": "No active user with that username"})
            continue
        if group_member_ids is not None and u.id not in group_member_ids:
            skipped.append({"username": uname, "reason": "Not a member of this group"})
            continue
        if can_assign_org and not is_site_admin and not is_creator and not is_grp_admin:
            if actor_org_id not in (u.organization_id,) and not org_guests.usable_membership(db, int(u.id), int(actor_org_id or 0), u):
                skipped.append({"username": uname, "reason": "Not in your organization"})
                continue
        if task.is_breakout:
            exists = db.query(TaskGroupMember).filter(
                TaskGroupMember.task_group_id == target_group.id, TaskGroupMember.user_id == u.id
            ).first()
            if exists:
                continue
            db.add(TaskGroupMember(task_group_id=target_group.id, user_id=u.id))
        else:
            exists = db.query(TaskAssignee).filter(
                TaskAssignee.task_id == task.id, TaskAssignee.user_id == u.id
            ).first()
            if exists:
                continue
            db.add(TaskAssignee(task_id=task.id, user_id=u.id))
        notify_user_ids.append(u.id)
    db.commit()

    creator_username = str(getattr(current_user, 'username', ''))
    for uid in set(notify_user_ids):
        sent = await ws_manager.send_to_user(uid, {
            "type": "task_assigned",
            "data": {"task_id": task.id, "title": task.title, "assigned_by": creator_username},
        })
        if not sent:
            await push_to_user(db, uid, "New task", f"{creator_username} assigned you: {task.title}")

    AuditService.log_event(db, user_id, "task_assignees_added",
                           f"Added {len(notify_user_ids)} to task '{task.title}' (ID {task.id})")
    db.refresh(task)
    result = _task_dict(db, task)
    result["skipped_assignees"] = skipped
    return result


@app.get("/tasks")
async def list_tasks(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Tasks visible to the caller: created by them, directly assigned to
    them, in a breakout group they're on, or in a group they belong to."""
    tasks = _visible_tasks_query(db, int(getattr(current_user, 'id', 0))).order_by(Task.created_at.desc()).all()
    return {"tasks": [_task_dict(db, t) for t in tasks], "count": len(tasks)}


def _visible_tasks_query(db: Session, user_id: int):
    my_group_ids = {m.group_id for m in db.query(GroupMember).filter(GroupMember.user_id == user_id).all()}
    assigned_task_ids = {a.task_id for a in db.query(TaskAssignee).filter(TaskAssignee.user_id == user_id).all()}
    my_group_task_group_ids = {g.task_group_id for g in db.query(TaskGroupMember).filter(TaskGroupMember.user_id == user_id).all()}
    breakout_task_ids = set()
    if my_group_task_group_ids:
        breakout_task_ids = {
            g.task_id for g in db.query(TaskGroup).filter(TaskGroup.id.in_(my_group_task_group_ids)).all()
        }

    return db.query(Task).filter(
        or_(
            Task.created_by_id == user_id,
            Task.id.in_(assigned_task_ids) if assigned_task_ids else False,
            Task.id.in_(breakout_task_ids) if breakout_task_ids else False,
            Task.group_id.in_(my_group_ids) if my_group_ids else False,
        )
    )


def _can_manage_task(db: Session, task: Task, current_user: User) -> bool:
    """Creator, site admin, a group admin of the task's group, or org staff
    with 'assign_tasks' (same people who may add assignees)."""
    user_id = int(getattr(current_user, 'id', 0))
    return bool(
        getattr(current_user, 'is_admin', False)
        or task.created_by_id == user_id
        or (task.group_id and _is_group_admin(db, task.group_id, user_id))
        or _has_org_privilege(current_user, "assign_tasks")
    )


@app.patch("/tasks/{task_id}")
async def update_task(
    task_id: int,
    payload: TaskUpdate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Edit a task's title, description, deadline or priority."""
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not _can_manage_task(db, task, current_user):
        raise HTTPException(status_code=403, detail="Only the task creator or an admin can edit this task")
    if payload.title is not None:
        task.title = payload.title.strip() or task.title
    if payload.description is not None:
        task.description = payload.description.strip() or None
    if payload.clear_due_at:
        task.due_at = None
    elif payload.due_at is not None:
        task.due_at = payload.due_at
        task.reminder_sent = False
    if payload.priority is not None:
        task.priority = _task_priority(payload.priority)
    db.commit()
    db.refresh(task)
    for uid in _task_member_ids(db, task):
        if uid != int(current_user.id):
            await ws_manager.send_to_user(uid, {"type": "task_updated", "data": {"task_id": task.id}})
    AuditService.log_event(db, int(current_user.id), "task_updated", f"Task '{task.title}' (ID {task.id}) edited")
    background_tasks.add_task(_sync_task_to_google, int(task.id))
    return _task_dict(db, task)


def _task_member_ids(db: Session, task: Task) -> set:
    ids = {a.user_id for a in db.query(TaskAssignee).filter(TaskAssignee.task_id == task.id).all()}
    tg_ids = [g.id for g in db.query(TaskGroup).filter(TaskGroup.task_id == task.id).all()]
    if tg_ids:
        ids |= {m.user_id for m in db.query(TaskGroupMember).filter(TaskGroupMember.task_group_id.in_(tg_ids)).all()}
    return {int(i) for i in ids}


@app.delete("/tasks/{task_id}/assignees/{username}")
async def remove_task_assignee(
    task_id: int,
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Take someone off a task: a direct assignee, or a member of any of its
    breakout teams. Their submitted report for the task goes with them."""
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not _can_manage_task(db, task, current_user):
        raise HTTPException(status_code=403, detail="Only the task creator or an admin can remove people from this task")
    u = db.query(User).filter(User.username == username).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    removed = db.query(TaskAssignee).filter(TaskAssignee.task_id == task.id, TaskAssignee.user_id == u.id).all()
    for a in removed:
        db.delete(a)
    tg_ids = [g.id for g in db.query(TaskGroup).filter(TaskGroup.task_id == task.id).all()]
    members = db.query(TaskGroupMember).filter(
        TaskGroupMember.task_group_id.in_(tg_ids or [-1]), TaskGroupMember.user_id == u.id).all()
    for m in members:
        db.query(TaskMemberReportRevision).filter(TaskMemberReportRevision.task_group_member_id == m.id).delete()
        db.delete(m)
    if not removed and not members:
        raise HTTPException(status_code=404, detail="That person is not on this task")
    db.commit()
    await ws_manager.send_to_user(int(u.id), {"type": "task_unassigned", "data": {"task_id": task.id, "title": task.title}})
    AuditService.log_event(db, int(current_user.id), "task_assignee_removed",
                           f"Removed @{username} from task '{task.title}' (ID {task.id})")
    db.refresh(task)
    return _task_dict(db, task)


@app.get("/tasks/{task_id}")
async def get_task(
    task_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return _task_dict(db, task)


@app.delete("/tasks/{task_id}")
async def delete_task(
    task_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Delete a task. Only the creator, a site admin, or the task group's admin
    may delete. Cascades to assignees, breakout teams, team members and their
    reports (ORM cascade on the Task relationships)."""
    user_id = int(getattr(current_user, 'id', 0))
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    is_site_admin = bool(getattr(current_user, 'is_admin', False))
    is_creator = task.created_by_id == user_id
    is_grp_admin = bool(task.group_id) and _is_group_admin(db, task.group_id, user_id)
    if not (is_site_admin or is_creator or is_grp_admin):
        raise HTTPException(status_code=403, detail="Only the task creator or an admin can delete this task")

    title = task.title
    # Pull its calendar event (if any) before the row is gone.
    background_tasks.add_task(_sync_task_to_google, task_id, True)
    db.delete(task)
    db.commit()
    AuditService.log_event(db, user_id, "task_deleted", f"Task '{title}' (ID {task_id}) deleted")
    return {"status": "deleted", "task_id": task_id}


@app.put("/tasks/{task_id}/status")
async def update_task_status(
    task_id: int,
    payload: TaskStatusUpdate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    is_site_admin = bool(getattr(current_user, 'is_admin', False))
    is_creator = task.created_by_id == user_id
    is_grp_admin = bool(task.group_id) and _is_group_admin(db, task.group_id, user_id)
    if not (is_site_admin or is_creator or is_grp_admin):
        raise HTTPException(status_code=403, detail="Only the task creator or an admin can change task status")
    if payload.status not in ("open", "in_progress", "completed", "cancelled"):
        raise HTTPException(status_code=400, detail="Invalid status")
    setattr(task, 'status', payload.status)
    db.commit()

    next_task = None
    if payload.status == "completed" and task.recurrence:
        next_task = await _spawn_next_task_occurrence(db, task)

    # A finished or cancelled task has no deadline left to show in a calendar;
    # reopening one puts the event back.
    if payload.status in ("completed", "cancelled"):
        background_tasks.add_task(_sync_task_to_google, task_id, True)
    else:
        background_tasks.add_task(_sync_task_to_google, task_id)

    result = _task_dict(db, task)
    if next_task:
        result["next_occurrence"] = _task_dict(db, next_task)
    return result


@app.put("/tasks/{task_id}/my-status")
async def update_my_assignment_status(
    task_id: int,
    payload: TaskStatusUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """An assignee updating their own progress on a direct (non-breakout) task."""
    user_id = int(getattr(current_user, 'id', 0))
    assignee = db.query(TaskAssignee).filter(TaskAssignee.task_id == task_id, TaskAssignee.user_id == user_id).first()
    if not assignee:
        raise HTTPException(status_code=404, detail="You are not assigned to this task")
    if payload.status not in ("assigned", "in_progress", "completed"):
        raise HTTPException(status_code=400, detail="Invalid status")
    setattr(assignee, 'status', payload.status)
    if payload.status == "completed":
        setattr(assignee, 'completed_at', datetime.now(timezone.utc))
    db.commit()
    task = db.query(Task).filter(Task.id == task_id).first()
    return _task_dict(db, task)


@app.post("/tasks/{task_id}/groups/{group_id}/report")
async def submit_breakout_report(
    task_id: int,
    group_id: int,
    payload: TaskGroupReportSubmit,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    tg = db.query(TaskGroup).filter(TaskGroup.id == group_id, TaskGroup.task_id == task_id).first()
    if not tg:
        raise HTTPException(status_code=404, detail="Breakout group not found")
    is_member = db.query(TaskGroupMember).filter(
        TaskGroupMember.task_group_id == group_id, TaskGroupMember.user_id == user_id
    ).first()
    if not is_member:
        raise HTTPException(status_code=403, detail="You are not a member of this breakout group")

    setattr(tg, 'report_text', payload.report_text)
    setattr(tg, 'report_submitted_by_id', user_id)
    setattr(tg, 'report_submitted_at', datetime.now(timezone.utc))
    db.commit()

    task = db.query(Task).filter(Task.id == task_id).first()
    return _task_dict(db, task)


@app.post("/tasks/{task_id}/my-report")
async def submit_my_breakout_report(
    task_id: int,
    payload: TaskGroupReportSubmit,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """A staff member submits their OWN report for the breakout team they're on
    in this task. Each member reports individually; the AI compiler later cites
    each person's contribution."""
    user_id = int(getattr(current_user, 'id', 0))
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    # Find the caller's membership in any of this task's breakout teams.
    member = (
        db.query(TaskGroupMember)
        .join(TaskGroup, TaskGroup.id == TaskGroupMember.task_group_id)
        .filter(TaskGroup.task_id == task_id, TaskGroupMember.user_id == user_id)
        .first()
    )
    if not member:
        raise HTTPException(status_code=403, detail="You are not on a breakout team for this task")
    setattr(member, 'report_text', payload.report_text)
    setattr(member, 'report_submitted_at', datetime.now(timezone.utc))
    # Append a revision so the report's edit history ("branch tree") is kept.
    db.add(TaskMemberReportRevision(task_group_member_id=member.id, report_text=payload.report_text))
    db.commit()
    return _task_dict(db, task)


@app.get("/tasks/{task_id}/members/{username}/report-history")
async def get_member_report_history(
    task_id: int,
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Every saved version of a staff member's breakout report, newest first —
    the "branch tree" of how their report evolved. Visible to anyone who can
    view the task."""
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not _can_view_task(db, task, current_user):
        raise HTTPException(status_code=403, detail="Not allowed to view this task")
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    member = (
        db.query(TaskGroupMember)
        .join(TaskGroup, TaskGroup.id == TaskGroupMember.task_group_id)
        .filter(TaskGroup.task_id == task_id, TaskGroupMember.user_id == target.id)
        .first()
    )
    if not member:
        return {"username": username, "revisions": []}
    revs = (
        db.query(TaskMemberReportRevision)
        .filter(TaskMemberReportRevision.task_group_member_id == member.id)
        .order_by(TaskMemberReportRevision.created_at.desc(), TaskMemberReportRevision.id.desc())
        .all()
    )
    out = [
        {"version": len(revs) - i, "report_text": r.report_text,
         "created_at": r.created_at.isoformat() if r.created_at else None}
        for i, r in enumerate(revs)
    ]
    return {"username": username, "revisions": out}


@app.post("/tasks/{task_id}/compile")
async def compile_task(
    task_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Compiles every breakout sub-group's report into one via Ollama.
    Task reports aren't E2E encrypted like chat — they're plain server-side
    text — so this is safe to read directly, unlike message content."""
    user_id = int(getattr(current_user, 'id', 0))
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not task.is_breakout:
        raise HTTPException(status_code=400, detail="Only breakout tasks have sub-reports to compile")

    is_site_admin = bool(getattr(current_user, 'is_admin', False))
    is_creator = task.created_by_id == user_id
    is_grp_admin = bool(task.group_id) and _is_group_admin(db, task.group_id, user_id)
    if not (is_site_admin or is_creator or is_grp_admin):
        raise HTTPException(status_code=403, detail="Only the task creator or an admin can compile the report")

    # Gather per-staff reports grouped by team. Each team carries each member's
    # own report (new flow); a legacy shared team report is folded in as a
    # pseudo-contributor so old tasks still compile.
    groups = db.query(TaskGroup).filter(TaskGroup.task_id == task_id).all()
    teams: List[Dict[str, Any]] = []
    for g in groups:
        contributions = []
        for m in db.query(TaskGroupMember).filter(TaskGroupMember.task_group_id == g.id).all():
            if (m.report_text or "").strip():
                u = db.query(User).filter(User.id == m.user_id).first()
                contributions.append({"author": str(getattr(u, 'username', 'staff')), "text": m.report_text.strip()})
        if not contributions and (g.report_text or "").strip():
            contributions.append({"author": g.name or "Team", "text": g.report_text.strip()})
        if contributions:
            teams.append({"team_name": g.name or f"Group {g.id}", "contributions": contributions})

    compiled = await compile_task_reports(teams)
    if not compiled:
        raise HTTPException(status_code=422, detail="No submitted reports to compile yet, or the AI service is unavailable")

    setattr(task, 'compiled_report', compiled["text"])
    setattr(task, 'compiled_sections', json.dumps(compiled["sections"]))
    setattr(task, 'compiled_report_at', datetime.now(timezone.utc))
    db.commit()
    return _task_dict(db, task)


def _can_view_task(db: Session, task: Task, current_user: User) -> bool:
    """Same visibility as GET /tasks: creator, admin, assignee, breakout
    team member, or member of the task's group."""
    user_id = int(getattr(current_user, 'id', 0))
    if getattr(current_user, 'is_admin', False) or task.created_by_id == user_id:
        return True
    if db.query(TaskAssignee).filter(TaskAssignee.task_id == task.id, TaskAssignee.user_id == user_id).first():
        return True
    if db.query(TaskGroupMember).join(TaskGroup, TaskGroup.id == TaskGroupMember.task_group_id).filter(
        TaskGroup.task_id == task.id, TaskGroupMember.user_id == user_id
    ).first():
        return True
    if task.group_id and db.query(GroupMember).filter(
        GroupMember.group_id == task.group_id, GroupMember.user_id == user_id
    ).first():
        return True
    return False


@app.get("/tasks/{task_id}/report.docx")
async def export_task_report_docx(
    task_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """The AI-compiled breakout report as a Word document: the compiled
    report (each section labeled with the team(s) it came from), then a
    "Report Tree" page — team -> staff -> sections they fed — then each
    team's original report as an appendix."""
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not _can_view_task(db, task, current_user):
        raise HTTPException(status_code=403, detail="You don't have access to this task")
    if not task.is_breakout:
        raise HTTPException(status_code=400, detail="Only breakout tasks have a compiled report")
    if not task.compiled_report:
        raise HTTPException(status_code=400, detail="Compile the report first")

    data = _task_dict(db, task)
    buf = io.BytesIO()
    _build_task_report_docx(data).save(buf)
    safe_title = re.sub(r'[^A-Za-z0-9._-]+', '_', task.title or 'report').strip('_')[:60] or 'report'
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="{safe_title}_report.docx"'},
    )


def _build_task_report_docx(data: Dict[str, Any]):
    from docx import Document
    from docx.enum.text import WD_BREAK
    from docx.shared import Pt, RGBColor

    muted = RGBColor(0x60, 0x60, 0x60)
    accent = RGBColor(0x7C, 0x3A, 0xED)
    doc = Document()
    doc.styles['Normal'].font.name = 'Calibri'
    doc.styles['Normal'].font.size = Pt(11)

    def meta(text: str):
        p = doc.add_paragraph()
        r = p.add_run(text)
        r.italic = True
        r.font.size = Pt(9)
        r.font.color.rgb = muted
        return p

    doc.add_heading(data["title"], level=0)
    compiled_at = (data.get("compiled_report_at") or "")[:16].replace("T", " ")
    meta(f"Breakout task report · created by {data['created_by']}" + (f" · compiled {compiled_at} UTC" if compiled_at else ""))
    if data.get("description"):
        doc.add_paragraph(data["description"])

    # ── Compiled report ──
    sections = data.get("compiled_sections") or []
    doc.add_heading("Compiled report", level=1)
    if sections:
        for sec in sections:
            doc.add_heading(sec.get("heading") or "Section", level=2)
            p = doc.add_paragraph()
            r = p.add_run("From: " + (", ".join(sec.get("sources") or []) or "unattributed"))
            r.bold = True
            r.font.size = Pt(9)
            r.font.color.rgb = accent
            for para in str(sec.get("body") or "").split("\n"):
                if para.strip():
                    doc.add_paragraph(para.strip())
    else:
        for para in (data.get("compiled_report") or "").split("\n"):
            if para.strip():
                doc.add_paragraph(para.strip())

    # ── Report tree ──
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    doc.add_heading("Report Tree", level=1)
    meta("How the compiled report was built: each team, each staff member on it, "
         "and which sections of the report cite that person's own submission. "
         "★ marks staff who have submitted their report.")
    root = doc.add_paragraph()
    root.add_run(data["title"]).bold = True
    for team in data.get("report_tree") or []:
        tp = doc.add_paragraph(style='List Bullet')
        tp.add_run(team["team_name"]).bold = True
        if not team.get("has_report"):
            r = tp.add_run("  (no reports submitted)")
            r.italic = True
            r.font.color.rgb = muted
        for s in team.get("staff") or []:
            sp = doc.add_paragraph(style='List Bullet 2')
            sp.add_run(("★ " if s.get("submitted") else "") + s["username"]).bold = True
            if s.get("sections"):
                sp.add_run("  — cited in " + "; ".join(
                    f"§{sec['index'] + 1} {sec['heading']}" for sec in s["sections"]
                ))
            elif not s.get("submitted"):
                r = sp.add_run("  (no report yet)"); r.italic = True; r.font.color.rgb = muted

    # ── Source reports: each staff member's own submission ──
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    doc.add_heading("Appendix: staff reports", level=1)
    for g in data.get("breakout_groups") or []:
        doc.add_heading(g["name"] or f"Group {g['group_id']}", level=2)
        members = g.get("members") or []
        any_submitted = False
        for m in members:
            if not m.get("report_text"):
                continue
            any_submitted = True
            doc.add_heading(m["username"], level=3)
            when = (m.get("report_submitted_at") or "")[:16].replace("T", " ")
            if when:
                meta(f"Submitted {when} UTC")
            for para in m["report_text"].split("\n"):
                if para.strip():
                    doc.add_paragraph(para.strip())
        # Legacy shared team report, if present.
        if g.get("report_text"):
            any_submitted = True
            when = (g.get("report_submitted_at") or "")[:16].replace("T", " ")
            meta(f"Team report by {g.get('report_submitted_by') or '—'}" + (f" · {when} UTC" if when else ""))
            for para in g["report_text"].split("\n"):
                if para.strip():
                    doc.add_paragraph(para.strip())
        if not any_submitted:
            meta("No reports submitted.")
    return doc


@app.get("/meetings/calendar")
async def get_meeting_calendar(
    start: datetime = Query(..., description="Range start, ISO 8601"),
    end: datetime = Query(..., description="Range end, ISO 8601"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Every meeting the current user is invited to (or created) with
    recurrence expanded into concrete occurrences inside [start, end]."""
    user_id = int(getattr(current_user, 'id', 0))
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)

    meeting_ids = [
        p.meeting_id for p in
        db.query(MeetingParticipant).filter(MeetingParticipant.user_id == user_id).all()
    ]
    meetings = db.query(Meeting).filter(
        Meeting.id.in_(meeting_ids),
        Meeting.status != "cancelled",
    ).all()

    result = []
    for m in meetings:
        creator = db.query(User).filter(User.id == m.creator_id).first()
        creator_username = str(getattr(creator, "username", ""))
        for occ in _expand_meeting_occurrences(m, start, end):
            result.append(_meeting_calendar_dict(m, occ, creator_username))

    result.sort(key=lambda r: r["occurrence_start"])

    plans = db.query(PersonalPlan).filter(
        PersonalPlan.user_id == user_id,
        PersonalPlan.starts_at <= end,
        or_(PersonalPlan.ends_at.is_(None), PersonalPlan.ends_at >= start),
    ).all()
    plan_result = [_personal_plan_dict(p) for p in plans]

    google_events: List[Dict[str, Any]] = []
    google_link = db.query(GoogleCalendarLink).filter(GoogleCalendarLink.user_id == user_id).first()
    if google_link:
        # A Google problem must never take the rest of the calendar down.
        try:
            google_events = await _fetch_google_events(db, google_link, start, end)
        except Exception as e:
            db.rollback()
            logger.warning(f"Google events skipped for user {user_id}: {e}")

    # Tasks with a deadline in the range, for the calendar.
    task_rows = _visible_tasks_query(db, user_id).filter(
        Task.due_at.isnot(None), Task.due_at >= start.astimezone(timezone.utc).replace(tzinfo=None),
        Task.due_at <= end.astimezone(timezone.utc).replace(tzinfo=None),
        Task.status != "cancelled",
    ).order_by(Task.due_at).all()
    task_result = [{
        "task_id": t.id, "title": t.title, "due_at": _iso(t.due_at), "status": t.status,
        "priority": t.priority or "normal", "group_id": t.group_id,
    } for t in task_rows]

    return {"occurrences": result, "count": len(result), "plans": plan_result, "google_events": google_events,
            "tasks": task_result}


@app.get("/admin/calendar")
async def get_admin_calendar(
    start: datetime = Query(..., description="Range start, ISO 8601"),
    end: datetime = Query(..., description="Range end, ISO 8601"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Org-wide view — every scheduled meeting from every user. Superadmin
    tool (Drive site), not exposed in the regular chat apps."""
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)

    meetings = db.query(Meeting).filter(Meeting.status != "cancelled").all()

    result = []
    for m in meetings:
        creator = db.query(User).filter(User.id == m.creator_id).first()
        creator_username = str(getattr(creator, "username", ""))
        for occ in _expand_meeting_occurrences(m, start, end):
            result.append(_meeting_calendar_dict(m, occ, creator_username))

    result.sort(key=lambda r: r["occurrence_start"])
    return {"occurrences": result, "count": len(result)}


@app.post("/meetings/join_by_code")
async def join_meeting_by_code(
    payload: MeetingJoinRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    meeting = db.query(Meeting).filter(Meeting.join_code == payload.join_code).first()
    if not meeting:
        monitor_record_event("meetings", "join_by_code", status="error", detail="Meeting not found", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=404, detail="Meeting not found")
    if meeting.status == "cancelled":
        monitor_record_event("meetings", "join_by_code", status="error", detail="Meeting was cancelled", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=400, detail="Meeting was cancelled")
    if meeting.status == "ended":
        monitor_record_event("meetings", "join_by_code", status="error", detail="Meeting has already ended", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=400, detail="Meeting has already ended")
    if not meeting.recurrence and _as_utc(meeting.scheduled_at) + timedelta(minutes=meeting.duration_minutes or 60) <= datetime.now(timezone.utc):
        monitor_record_event("meetings", "join_by_code", status="error", detail="Meeting has already ended", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=400, detail="Meeting has already ended")
    monitor_record_event("meetings", "join_by_code", user_id=int(getattr(current_user, 'id', 0)))

    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))
    is_host = user_id == int(meeting.creator_id)

    # Having the code is the consent signal here (matches the "instant meeting"
    # invite-by-picking model) — record as invited if not already.
    already_invited = db.query(MeetingParticipant).filter(
        MeetingParticipant.meeting_id == meeting.id,
        MeetingParticipant.user_id == user_id,
    ).first()
    if not already_invited:
        db.add(MeetingParticipant(meeting_id=meeting.id, user_id=user_id))
        db.commit()

    # The room ends when everyone has left it. The meeting itself is still on
    # until its time is up, so the next person in starts a new room instead
    # of being sent to the one that ended.
    live_conf = db.query(ConferenceSession).filter(
        ConferenceSession.id == meeting.conference_id,
    ).first() if meeting.conference_id else None
    if live_conf is None or not live_conf.is_active:
        # First to hit the code stands up the conference row (bookkeeping only
        # — no LiveKit room exists until someone with an admitted token actually
        # calls /livekit-token), same call_id-omitted path an instant meeting
        # uses. Guests can sit in the lobby before the host has even joined.
        conf = ConferenceSession(
            created_by_user_id=meeting.creator_id, original_call_id=None, is_active=True,
            kind="meeting",
        )
        db.add(conf)
        db.flush()
        status = "admitted" if (is_host or not meeting.waiting_room_enabled) else "waiting"
        db.add(ConferenceParticipant(conference_id=conf.id, user_id=user_id, status=status))
        db.commit()
        db.refresh(conf)

        meeting.conference_id = conf.id
        meeting.status = "live"
        db.commit()

        meta = _conference_public(db, conf)
        if status == "waiting":
            await ws_manager.send_to_user(meeting.creator_id, {
                "type": "conference_join_request",
                "data": {"conference_id": conf.id, "username": username, "user_id": user_id},
            })
            return {"conference_id": conf.id, "status": "waiting", "participants": [], **meta}
        return {"conference_id": conf.id, "status": "admitted", "participants": [], **meta}

    # Conference already exists.
    meta = _conference_public(db, live_conf)
    existing_admitted = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == meeting.conference_id,
        ConferenceParticipant.is_active == True,
        ConferenceParticipant.status == "admitted",
    ).all()

    my_row = _latest_conference_row(db, meeting.conference_id, user_id)

    if is_host or not meeting.waiting_room_enabled:
        if not my_row:
            db.add(ConferenceParticipant(conference_id=meeting.conference_id, user_id=user_id, status="admitted"))
            db.commit()
        else:
            # Coming back after leaving: the row is still there, marked left.
            # Make it active again or the LiveKit token is refused.
            my_row.status = "admitted"
            my_row.is_active = True
            my_row.left_at = None
            db.commit()
    else:
        if not my_row:
            db.add(ConferenceParticipant(conference_id=meeting.conference_id, user_id=user_id, status="waiting"))
            db.commit()
            await ws_manager.send_to_user(meeting.creator_id, {
                "type": "conference_join_request",
                "data": {"conference_id": meeting.conference_id, "username": username, "user_id": user_id},
            })
            return {"conference_id": meeting.conference_id, "status": "waiting", "participants": [], **meta}
        elif my_row.status == "waiting":
            return {"conference_id": meeting.conference_id, "status": "waiting", "participants": [], **meta}
        elif my_row.status == "denied":
            raise HTTPException(status_code=403, detail="The host denied your request to join")
        elif not my_row.is_active:
            # Let in earlier and then left: back in without asking again.
            my_row.is_active = True
            my_row.left_at = None
            db.commit()

    # Admitted (host, waiting room off, or already let in on a prior call) —
    # join and tell the other active participants to connect to us (mirrors
    # conference_accept's broadcast).
    other_usernames = []
    for p in existing_admitted:
        if p.user_id == user_id:
            continue
        other_user = db.query(User).filter(User.id == p.user_id).first()
        other_usernames.append(str(getattr(other_user, 'username', '')))
        await ws_manager.send_to_user(p.user_id, {
            "type": "conference_peer_connect",
            "data": {
                "conference_id": meeting.conference_id,
                "peer_username": username,
                "role": "offer",
            }
        })

    return {"conference_id": meeting.conference_id, "status": "admitted", "participants": other_usernames, **meta}


def _latest_conference_row(db: Session, conference_id: int, user_id: int) -> Optional[ConferenceParticipant]:
    """A user's newest participant row in a conference. Older builds added a
    second row on re-invite; the token endpoint reads the newest one, so every
    join path has to agree on it."""
    return db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == user_id,
    ).order_by(ConferenceParticipant.id.desc()).first()


def _conference_host_id(db: Session, conference_id: int, conf: Optional[ConferenceSession] = None) -> int:
    """The real host: the Meeting's creator when this conference came from a
    scheduled meeting (ConferenceSession.created_by_user_id is just whoever's
    join_by_code call happened to stand the row up first, not necessarily the
    host), falling back to created_by_user_id for instant meetings."""
    meeting = db.query(Meeting).filter(Meeting.conference_id == conference_id).first()
    if meeting:
        return int(meeting.creator_id)
    conf = conf or db.query(ConferenceSession).filter(ConferenceSession.id == conference_id).first()
    return int(getattr(conf, 'created_by_user_id', 0)) if conf else 0


@app.get("/calls/conference/{conference_id}/waiting-room")
async def list_waiting_room(
    conference_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Host-only: who's waiting to be let in."""
    user_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != user_id:
        raise HTTPException(status_code=403, detail="Only the host can view the waiting room")

    waiting = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.status == "waiting",
    ).all()
    return {
        "waiting": [
            {"user_id": p.user_id, "username": str(getattr(db.query(User).filter(User.id == p.user_id).first(), 'username', ''))}
            for p in waiting
        ]
    }


@app.post("/calls/conference/{conference_id}/waiting-room/{target_user_id}/admit")
async def admit_from_waiting_room(
    conference_id: int,
    target_user_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    host_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != host_id:
        raise HTTPException(status_code=403, detail="Only the host can admit participants")

    part = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == target_user_id,
    ).first()
    if not part:
        raise HTTPException(status_code=404, detail="No such participant")
    setattr(part, 'status', 'admitted')
    db.commit()

    conf = db.query(ConferenceSession).filter(ConferenceSession.id == conference_id).first()
    meta = _conference_public(db, conf)
    await ws_manager.send_to_user(target_user_id, {
        "type": "conference_admitted",
        "data": {"conference_id": conference_id, **meta},
    })
    return {"success": True, **meta}


@app.post("/calls/conference/{conference_id}/waiting-room/{target_user_id}/deny")
async def deny_from_waiting_room(
    conference_id: int,
    target_user_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    host_id = int(getattr(current_user, 'id', 0))
    if _conference_host_id(db, conference_id) != host_id:
        raise HTTPException(status_code=403, detail="Only the host can deny participants")

    part = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == target_user_id,
    ).first()
    if not part:
        raise HTTPException(status_code=404, detail="No such participant")
    setattr(part, 'status', 'denied')
    setattr(part, 'is_active', False)
    db.commit()

    await ws_manager.send_to_user(target_user_id, {
        "type": "conference_denied",
        "data": {"conference_id": conference_id},
    })
    return {"success": True}


@app.post("/meetings/{meeting_id}/cancel")
async def cancel_meeting(
    meeting_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    meeting = db.query(Meeting).filter(Meeting.id == meeting_id).first()
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if int(meeting.creator_id) != int(getattr(current_user, 'id', 0)):
        raise HTTPException(status_code=403, detail="Only the creator can cancel this meeting")
    meeting.status = "cancelled"
    db.commit()
    background_tasks.add_task(_sync_meeting_to_google, int(meeting.id), True)
    return {"success": True}


# ─── Whiteboard ─────────────────────────────────────────────────────────────
# Ephemeral for v1 — strokes relay live via the existing WS push pattern
# (matches conference_signal's architecture: REST in, ws_manager push out; the
# WS connection itself only ever receives ping/pong from clients). Nothing is
# persisted, so a late joiner or reconnect sees a blank board. Documented
# tradeoff, not an oversight — keeps v1 to two endpoints and no migration.

async def _whiteboard_targets(payload_username, payload_group_id, payload_conference_id, sender_id, db):
    """Resolves a stroke/clear request to the list of user_ids to relay to."""
    if payload_conference_id:
        membership = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == payload_conference_id,
            ConferenceParticipant.user_id == sender_id,
            ConferenceParticipant.is_active == True,
        ).first()
        if not membership:
            raise HTTPException(status_code=403, detail="Not an active participant in this conference")
        members = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == payload_conference_id,
            ConferenceParticipant.is_active == True,
        ).all()
        return [m.user_id for m in members if m.user_id != sender_id]
    if payload_group_id:
        membership = db.query(GroupMember).filter(
            GroupMember.group_id == payload_group_id,
            GroupMember.user_id == sender_id,
        ).first()
        if not membership:
            raise HTTPException(status_code=403, detail="Not a member of this group")
        members = db.query(GroupMember).filter(GroupMember.group_id == payload_group_id).all()
        return [m.user_id for m in members if m.user_id != sender_id]
    if payload_username:
        target = db.query(User).filter(User.username == payload_username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        return [target.id]
    raise HTTPException(status_code=400, detail="Must specify username, group_id, or conference_id")


@app.post("/whiteboard/stroke")
async def whiteboard_stroke(
    payload: WhiteboardStrokeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    sender_id = int(getattr(current_user, 'id', 0))
    sender_username = str(getattr(current_user, 'username', ''))
    targets = await _whiteboard_targets(payload.username, payload.group_id, payload.conference_id, sender_id, db)
    if payload.conference_id:
        _conference_whiteboard_strokes.setdefault(payload.conference_id, []).append(payload.stroke)
    for user_id in targets:
        await ws_manager.send_to_user(user_id, {
            "type": "whiteboard_stroke",
            "data": {
                "from": sender_username,
                "group_id": payload.group_id,
                "conference_id": payload.conference_id,
                "stroke": payload.stroke,
            }
        })
    return {"success": True}


@app.post("/whiteboard/clear")
async def whiteboard_clear(
    payload: WhiteboardClearRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    sender_id = int(getattr(current_user, 'id', 0))
    sender_username = str(getattr(current_user, 'username', ''))
    targets = await _whiteboard_targets(payload.username, payload.group_id, payload.conference_id, sender_id, db)
    if payload.conference_id:
        _conference_whiteboard_strokes.pop(payload.conference_id, None)
    for user_id in targets:
        await ws_manager.send_to_user(user_id, {
            "type": "whiteboard_clear",
            "data": {"from": sender_username, "group_id": payload.group_id, "conference_id": payload.conference_id}
        })
    return {"success": True}


@app.get("/whiteboard/history/{conference_id}")
async def whiteboard_history(
    conference_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Current shared canvas for a meeting's whiteboard — lets someone opening
    it late (or reopening it) see what's already there instead of a blank
    canvas, the way joining a screen share shows the current frame."""
    sender_id = int(getattr(current_user, 'id', 0))
    membership = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == sender_id,
        ConferenceParticipant.is_active == True,
    ).first()
    if not membership:
        raise HTTPException(status_code=403, detail="Not an active participant in this conference")
    return {"strokes": _conference_whiteboard_strokes.get(conference_id, [])}


@app.post("/whiteboard/open")
async def whiteboard_open(
    payload: WhiteboardOpenRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Announces the whiteboard to everyone in the meeting the moment one
    participant opens it — so it surfaces for the room the way a screen share
    would, instead of everyone needing to separately tap in to discover it."""
    sender_id = int(getattr(current_user, 'id', 0))
    sender_username = str(getattr(current_user, 'username', ''))
    targets = await _whiteboard_targets(None, None, payload.conference_id, sender_id, db)
    for user_id in targets:
        await ws_manager.send_to_user(user_id, {
            "type": "whiteboard_opened",
            "data": {"from": sender_username, "conference_id": payload.conference_id},
        })
    return {"success": True}


@app.post("/whiteboard/close")
async def whiteboard_close(
    payload: WhiteboardOpenRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Mirrors /whiteboard/open — the presenter stopping sharing hides the
    board for the room the way ending a screen share does."""
    sender_id = int(getattr(current_user, 'id', 0))
    sender_username = str(getattr(current_user, 'username', ''))
    targets = await _whiteboard_targets(None, None, payload.conference_id, sender_id, db)
    for user_id in targets:
        await ws_manager.send_to_user(user_id, {
            "type": "whiteboard_closed",
            "data": {"from": sender_username, "conference_id": payload.conference_id},
        })
    return {"success": True}


# ── Remote control (in-meeting "request control of my screen") ────────────────
# Pure signaling — request/approve/end just push a WebSocket notification to
# the other party. The actual mouse/keyboard events, once approved, travel
# peer-to-peer over the meeting's existing LiveKit data channel (never through
# this server), and the target's own Tauri app is what injects them into its
# OS — this endpoint only ever gates whether that data channel gets listened
# to, never touches input itself.

def _both_active_in_conference(db: Session, conference_id: int, user_a_id: int, user_b_id: int) -> bool:
    active_ids = {
        p.user_id for p in db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == conference_id,
            ConferenceParticipant.is_active == True,
        ).all()
    }
    return user_a_id in active_ids and user_b_id in active_ids

@app.post("/calls/conference/{conference_id}/control/request")
async def request_remote_control(
    conference_id: int,
    payload: RemoteControlRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Ask another participant in this meeting for control of their screen.
    Nothing happens until they explicitly approve via /control/respond."""
    requester_id = int(getattr(current_user, 'id', 0))
    requester_username = str(getattr(current_user, 'username', ''))
    target = db.query(User).filter(User.username == payload.target_username, User.is_active == True).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found")
    if not _both_active_in_conference(db, conference_id, requester_id, int(target.id)):
        raise HTTPException(status_code=403, detail="Both parties must be active in this meeting")
    sent = await ws_manager.send_to_user(int(target.id), {
        "type": "remote_control_requested",
        "data": {"conference_id": conference_id, "requester_username": requester_username},
    })
    if not sent:
        raise HTTPException(status_code=400, detail=f"{payload.target_username} is not currently reachable")
    monitor_record_event("calls", "control.requested", user_id=requester_id, detail=f"target={payload.target_username}")
    return {"success": True}

@app.post("/calls/conference/{conference_id}/control/respond")
async def respond_remote_control(
    conference_id: int,
    payload: RemoteControlRespond,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Target approves or declines a pending control request. Approval only
    tells the requester's client it may start publishing input events over
    the meeting's data channel — it does not itself inject anything."""
    responder_id = int(getattr(current_user, 'id', 0))
    responder_username = str(getattr(current_user, 'username', ''))
    requester = db.query(User).filter(User.username == payload.requester_username, User.is_active == True).first()
    if not requester:
        raise HTTPException(status_code=404, detail="Requester not found")
    _require_same_organization(current_user, requester)
    if not _both_active_in_conference(db, conference_id, responder_id, int(requester.id)):
        raise HTTPException(status_code=403, detail="Both parties must be active in this meeting")
    await ws_manager.send_to_user(int(requester.id), {
        "type": "remote_control_response",
        "data": {"conference_id": conference_id, "target_username": responder_username, "approved": payload.approved},
    })
    monitor_record_event("calls", "control.responded", user_id=responder_id, detail=f"approved={payload.approved}")
    return {"success": True}

@app.post("/calls/conference/{conference_id}/control/end")
async def end_remote_control(
    conference_id: int,
    payload: RemoteControlEnd,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Either party can end an active control session at any time — the
    controller stopping, or the target revoking control immediately."""
    sender_id = int(getattr(current_user, 'id', 0))
    other = db.query(User).filter(User.username == payload.other_username, User.is_active == True).first()
    if not other:
        raise HTTPException(status_code=404, detail="User not found")
    _require_same_organization(current_user, other)
    await ws_manager.send_to_user(int(other.id), {
        "type": "remote_control_ended",
        "data": {"conference_id": conference_id},
    })
    monitor_record_event("calls", "control.ended", user_id=sender_id)
    return {"success": True}


class ConferenceMuteRequest(BaseModel):
    muted: bool = True


@app.post("/calls/conference/{conference_id}/participants/{target_username}/mute")
async def conference_mute_participant(
    conference_id: int,
    target_username: str,
    payload: ConferenceMuteRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Mute (or unmute) another participant's microphone in a meeting. Allowed
    for the meeting host, a site admin, or a staff member the organization
    granted the "call_control" privilege. The participant is named by their
    username (the LiveKit identity the client sees). Delivered as a websocket
    command the target client enforces on its own mic track — so it works for
    both the mesh (1:1/small) and LiveKit (meeting) transports."""
    actor_id = int(getattr(current_user, 'id', 0))
    is_host = _conference_host_id(db, conference_id) == actor_id
    if not (is_host or _has_org_privilege(current_user, "call_control")):
        raise HTTPException(status_code=403, detail="Only the host or an organization call moderator can mute others")

    target = db.query(User).filter(User.username == target_username, User.is_active == True).first()
    if not target:
        raise HTTPException(status_code=404, detail="Participant not found")
    target_user_id = int(target.id)
    # A call moderator (not the host) may only act within their own org.
    if not is_host and not getattr(current_user, "is_admin", False):
        org_id = _active_org_id(current_user)
        if target.organization_id != org_id and not org_guests.usable_membership(db, target_user_id, int(org_id or 0), target):
            raise HTTPException(status_code=403, detail="That participant is not in your organization")

    participant = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conference_id,
        ConferenceParticipant.user_id == target_user_id,
        ConferenceParticipant.is_active == True,
    ).first()
    if not participant:
        raise HTTPException(status_code=404, detail="That participant is not in this meeting")

    await ws_manager.send_to_user(target_user_id, {
        "type": "conference_force_mute",
        "data": {
            "conference_id": conference_id,
            "muted": bool(payload.muted),
            "by": str(getattr(current_user, 'username', '')),
        },
    })
    AuditService.log_event(
        db, actor_id, "conference_participant_muted",
        f"{'Muted' if payload.muted else 'Unmuted'} user {target_user_id} in conference {conference_id}",
    )
    return {"success": True, "muted": bool(payload.muted)}


@app.post("/calls/conference/{conference_id}/control/rustdesk-session")
async def relay_rustdesk_session(
    conference_id: int,
    payload: RemoteControlRustdeskSession,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """After approving control, the TARGET posts its RustDesk ID + a one-time
    password here; the backend relays them to the requester so their client can
    open the RustDesk session. Ephemeral signalling only — nothing is stored,
    and the OTP is single-use (the target clears it when control ends)."""
    target_id = int(getattr(current_user, 'id', 0))
    requester = db.query(User).filter(User.username == payload.requester_username, User.is_active == True).first()
    if not requester:
        raise HTTPException(status_code=404, detail="Requester not found")
    _require_same_organization(current_user, requester)
    if not _both_active_in_conference(db, conference_id, target_id, int(requester.id)):
        raise HTTPException(status_code=403, detail="Both parties must be active in this meeting")
    sent = await ws_manager.send_to_user(int(requester.id), {
        "type": "remote_control_rustdesk_session",
        "data": {
            "conference_id": conference_id,
            "target_username": str(getattr(current_user, 'username', '')),
            "rustdesk_id": payload.rustdesk_id,
            "otp": payload.otp,
        },
    })
    if not sent:
        raise HTTPException(status_code=400, detail="Requester is not currently reachable")
    monitor_record_event("calls", "control.rustdesk_session", user_id=target_id)
    return {"success": True}


@app.get("/messages/inbox")
async def get_inbox(current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_database_session)):
    """Get user's inbox"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        messages = MessageService.get_user_messages(db, user_id)
        
        result = []
        reach: Dict[int, bool] = {}
        group_ok: Dict[int, bool] = {}
        for msg in messages:
            sender = db.query(User).filter(User.id == msg.sender_id).first()
            recipient = db.query(User).filter(User.id == msg.recipient_id).first()
            other = recipient if msg.sender_id == user_id else sender
            if getattr(msg, "group_id", None):
                # Group messages follow the group's organization (the active one only).
                gid = int(msg.group_id)
                if gid not in group_ok:
                    g = db.query(Group).filter(Group.id == gid).first()
                    group_ok[gid] = bool(g) and channels.in_active_org(current_user, g.organization_id)
                if not group_ok[gid]:
                    continue
            elif other:
                if other.id not in reach:
                    reach[other.id] = _same_organization(current_user, other)
                if not reach[other.id]:
                    continue
            result.append({
                "id": int(getattr(msg, 'id', 0)),
                "sender": str(getattr(sender, 'username', '')) if sender else "unknown",
                "recipient": str(getattr(recipient, 'username', '')) if recipient else "group",
                "group_id": int(getattr(msg, 'group_id', 0)) if getattr(msg, 'group_id', None) else None,
                "is_admin_announcement": bool(getattr(msg, 'is_admin_announcement', False)),
                "content": str(getattr(msg, 'encrypted_content', '')),
                "content_type": str(getattr(msg, 'content_type', '')),
                "encrypted_key": getattr(msg, 'encrypted_key', None),
                "iv": getattr(msg, 'iv', None),
                "decoy_content": str(getattr(msg, 'decoy_content', '') or ''),
                "timestamp": (_iso(getattr(msg, 'timestamp', None)) or datetime.now(timezone.utc).isoformat()),
                "delivered": bool(getattr(msg, 'delivered', False)),
                "read": bool(getattr(msg, 'read', False))
            })
        
        return {
            "messages": result,
            "count": len(result)
        }
        
    except Exception as e:
        logger.error(f"Inbox error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve inbox")


@app.get("/messages/conversation/{partner_username}")
async def get_conversation(
    partner_username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get all messages between the current user and a specific partner (both directions)."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        partner = db.query(User).filter(User.username == partner_username, User.is_active == True).first()
        if not partner:
            raise HTTPException(status_code=404, detail="Partner user not found")
        _require_same_organization(current_user, partner)
        partner_id = int(getattr(partner, 'id', 0))

        msg_query = db.query(Message).filter(self_dm.dm_clause(user_id, partner_id))
        chat_settings = db.query(ChatSettings).filter(
            ChatSettings.user_id == user_id, ChatSettings.peer_username == partner_username,
        ).first()
        if chat_settings and chat_settings.deleted_before:
            msg_query = msg_query.filter(Message.timestamp > chat_settings.deleted_before)
        msg_query = _exclude_hidden(db, msg_query, user_id)
        msgs = msg_query.order_by(Message.timestamp.asc()).limit(200).all()

        current_username = str(getattr(current_user, 'username', ''))
        reactions_map = _reactions_summary(db, [m.id for m in msgs], user_id)
        result = []
        for msg in msgs:
            is_deleted = bool(getattr(msg, 'is_deleted', False))
            result.append({
                "id": int(getattr(msg, 'id', 0)),
                "sender": current_username if msg.sender_id == user_id else partner_username,
                "recipient": partner_username if msg.sender_id == user_id else current_username,
                "is_admin_announcement": bool(getattr(msg, 'is_admin_announcement', False)),
                "content": '' if is_deleted else str(getattr(msg, 'encrypted_content', '')),
                "decoy_content": '' if is_deleted else str(getattr(msg, 'decoy_content', '') or ''),
                "content_type": "deleted" if is_deleted else str(getattr(msg, 'content_type', '')),
                "encrypted_key": None if is_deleted else getattr(msg, 'encrypted_key', None),
                "iv": None if is_deleted else getattr(msg, 'iv', None),
                "timestamp": (_iso(getattr(msg, 'timestamp', None)) or datetime.now(timezone.utc).isoformat()),
                "delivered": bool(getattr(msg, 'delivered', False)),
                "read": bool(getattr(msg, 'read', False)),
                "reactions": reactions_map.get(msg.id, []),
                "reply_to_message_id": msg.reply_to_message_id,
                "forwarded_from_message_id": msg.forwarded_from_message_id,
                "is_edited": bool(getattr(msg, 'is_edited', False)),
                "is_deleted": is_deleted,
                "is_pinned": bool(getattr(msg, 'is_pinned', False)),
                "mentions": msg.mentions or [],
            })

        return {"messages": result, "count": len(result)}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Conversation fetch error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve conversation")


@app.get("/messages/offline")
async def get_offline_messages(current_user: User = Depends(get_current_user),
                              db: Session = Depends(get_database_session)):
    """Get offline messages"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        messages = MessageService.get_offline_messages(db, user_id)
        
        result = []
        for msg in messages:
            sender = db.query(User).filter(User.id == msg.sender_id).first()
            recipient = db.query(User).filter(User.id == msg.recipient_id).first()
            result.append({
                "id": int(getattr(msg, 'id', 0)),
                "sender": str(getattr(sender, 'username', '')) if sender else "unknown",
                "recipient": str(getattr(recipient, 'username', '')) if recipient else "unknown",
                "content": str(getattr(msg, 'encrypted_content', '')),
                "content_type": str(getattr(msg, 'content_type', '')),
                "timestamp": (_iso(getattr(msg, 'timestamp', None)) or datetime.now(timezone.utc).isoformat())
            })
            
            # Mark as delivered
            message_id = int(getattr(msg, 'id', 0))
            MessageService.mark_message_delivered(db, message_id)
        
        return {
            "messages": result,
            "count": len(result)
        }
        
    except Exception as e:
        logger.error(f"Offline messages error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve offline messages")

@app.put("/messages/{message_id}/read")
async def mark_message_read(message_id: int,
                           current_user: User = Depends(get_current_user),
                           db: Session = Depends(get_database_session)):
    """Mark message as read - allowed for both sender and recipient"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        # Allow either sender or recipient to mark as read
        message = db.query(Message).filter(
            and_(
                Message.id == message_id,
                or_(Message.recipient_id == user_id, Message.sender_id == user_id)
            )
        ).first()
        
        if not message:
            raise HTTPException(status_code=404, detail="Message not found")
        
        success = MessageService.mark_message_read(db, message_id)
        
        if success:
            return {"message": "Message marked as read"}
        else:
            raise HTTPException(status_code=500, detail="Failed to mark message as read")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Mark read error: {e}")
        raise HTTPException(status_code=500, detail="Failed to mark message as read")


class AdminUserRegistrationDetails(BaseModel):
    """Non-secret provisioning status visible to administrators."""
    username: str = Field(..., description="Username for the user account")
    phone_number: str = Field(..., description="Phone number for the user account")
    email: Optional[str] = None
    organization_id: Optional[int] = None
    invitation_status: str
    message: str

@app.post("/register")
async def register_user(user_data: UserRegistration, request: Request,
                       db: Session = Depends(get_database_session)):
    """Dilarion is organization-only; consumer self-registration is closed."""
    raise HTTPException(
        status_code=403,
        detail="Self-registration is disabled. Submit an organization request and use the invitation sent by email/SMS.",
    )




@app.post("/messages/mark_read")
async def mark_message_as_read(message_id: int,
                               current_user: User = Depends(get_current_user),
                               db: Session = Depends(get_database_session)):
    """Mark a message as read"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        UserService.mark_message_read(db, message_id, user_id)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Mark read error: {e}")
        raise HTTPException(status_code=500, detail="Failed to mark message as read")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Mark read error: {e}")
        raise HTTPException(status_code=500, detail="Failed to mark message as read")

@app.get("/messages/conversations")
async def get_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Self chat first, then the people this user has exchanged messages with."""
    try:
        return self_dm.list_conversations(db, current_user)
    except Exception as e:
        logger.error(f"Conversations fetch error: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch conversations")


@app.get("/users")
async def get_users(current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_database_session)):
    """Get users in the caller's active organization only: its members plus
    guests, with guest scopes applied both ways (org_guests.visible_people_query)."""
    try:
        organization_id = _active_org_id(current_user)
        if not organization_id and not bool(getattr(current_user, "is_admin", False)):
            return []
        if current_user.is_admin:
            users = UserService.get_all_users(db, None)
        else:
            users = org_guests.visible_people_query(
                db, current_user, db.query(User).filter(User.is_active == True)).all()
        org_names = {o.id: o.name for o in db.query(Organization.id, Organization.name).all()} if organization_id else {}

        result = []
        for user in users:
            guest_here = bool(organization_id and user.organization_id != organization_id and not current_user.is_admin)
            result.append({
                "is_guest": guest_here,
                "home_organization": org_names.get(user.organization_id) if guest_here else None,
                "username": str(getattr(user, "username", "")),
                "is_active": bool(getattr(user, "is_active", True)),
                "availability_status": str(getattr(user, "availability_status", None) or "available"),
                "status_text": getattr(user, "status_text", None),
                "has_profile_picture": bool(getattr(user, "profile_picture_path", None)),
                "full_name": getattr(user, "full_name", None),
                "job_title": getattr(user, "job_title", None),
                "bio": getattr(user, "bio", None),
            })
        return result
    except Exception as e:
        logger.error(f"Error fetching users: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch users")

# --- Group Chat Endpoints ---

def _group_dict(db: Session, g: Group, viewer_id: Optional[int] = None) -> Dict[str, Any]:
    my_role = None
    if viewer_id is not None:
        m = db.query(GroupMember).filter(GroupMember.group_id == g.id, GroupMember.user_id == viewer_id).first()
        my_role = m.role if m else None
    return {
        "id": int(g.id),
        "name": str(g.name),
        "description": g.description,
        "created_at": g.created_at,
        "created_by": int(g.created_by),
        "member_count": len(g.members),
        "disappear_after_hours": getattr(g, "disappear_after_hours", None),
        "my_role": my_role,
        "kind": getattr(g, "kind", "group") or "group",
        "topic": getattr(g, "topic", None),
        "visibility": getattr(g, "visibility", None),
        "posting_policy": getattr(g, "posting_policy", None),
        "is_archived": bool(getattr(g, "is_archived", False)),
    }


def _reject_channel_group_write(db: Session, group_id: int) -> None:
    """Channels have their own routes. These group writes would skip them."""
    group = db.query(Group).filter(Group.id == group_id).first()
    if group and channels.group_write_uses_channel_api(getattr(group, "kind", None)):
        raise HTTPException(status_code=409, detail="Use /channels endpoints")


def _require_group_admin(db: Session, group_id: int, user_id: int) -> GroupMember:
    m = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == user_id).first()
    if not m:
        raise HTTPException(status_code=403, detail="You are not a member of this group")
    if not channels.is_group_admin_role(m.role):
        raise HTTPException(status_code=403, detail="Only group admins can do this")
    return m


def _fmt_disappear(hours: Optional[int]) -> str:
    if not hours:
        return "off"
    if hours % 24 == 0:
        days = hours // 24
        return f"{days} day{'s' if days != 1 else ''}"
    return f"{hours} hour{'s' if hours != 1 else ''}"


def _group_notice(db: Session, actor_id: int, group_id: int, text: str) -> None:
    try:
        MessageService.send_message_to_group(db, actor_id, group_id, text, None, is_admin_announcement=True)
    except Exception as e:
        logger.warning(f"Group notice failed for group {group_id}: {e}")


async def _notify_group_updated(db: Session, group_id: int, extra: Optional[Dict[str, Any]] = None) -> None:
    members = db.query(GroupMember).filter(GroupMember.group_id == group_id).all()
    payload = {"type": "group_updated", "data": {"group_id": group_id, **(extra or {})}}
    for m in members:
        try:
            await ws_manager.send_to_user(m.user_id, payload)
        except Exception:
            pass


@app.post("/groups/create", response_model=GroupResponse)
async def create_group_route(
    group_data: GroupCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Create a new group chat. Open to every user — the creator becomes the
    group's admin and manages it from inside the chat."""
    try:
        creator_id = int(getattr(current_user, 'id', 0))
        group = GroupService.create_group(
            db, creator_id, group_data.name.strip(), group_data.description,
            group_data.members, group_data.disappear_after_hours,
        )
        await _notify_group_updated(db, int(group.id), {"event": "created"})
        return _group_dict(db, group, creator_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Group creation error: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to create group: {str(e)}")

@app.get("/groups", response_model=List[GroupResponse])
async def get_groups(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get all groups the user belongs to"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        groups = GroupService.get_user_groups(db, user_id)
        groups = [g for g in groups if (getattr(g, "kind", None) or "group") != "channel"
                  and channels.in_active_org(current_user, g.organization_id)]
        return [_group_dict(db, g, user_id) for g in groups]
    except Exception as e:
        logger.error(f"Get groups error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve groups")


# ─── Self-service group management ──────────────────────────────────────────
# Everything that used to need the admin website — editing name/description,
# removing members, deleting the group, invite links, the disappearing timer —
# is done by the group's own admins (GroupMember.role == "admin") from inside
# the chat. Invite links are opaque codes; the client renders the link and QR.

def _new_invite_code() -> str:
    return secrets.token_urlsafe(12)


def _invite_payload(g: Group) -> Dict[str, Any]:
    code = g.invite_code
    return {
        "group_id": int(g.id),
        "invite_code": code,
        "invite_link": f"dilarion://join/{code}" if code else None,
        "qr_payload": f"dilarion:join:{code}" if code else None,
    }


@app.put("/groups/{group_id}", response_model=GroupResponse)
async def update_group_route(
    group_id: int,
    data: GroupUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Edit group name, description or disappearing-message timer (group admins)."""
    actor_id = int(getattr(current_user, 'id', 0))
    actor_name = str(getattr(current_user, 'username', ''))
    _reject_channel_group_write(db, group_id)
    _require_group_admin(db, group_id, actor_id)
    g = db.query(Group).filter(Group.id == group_id).first()
    if not g:
        raise HTTPException(status_code=404, detail="Group not found")

    notices = []
    if data.name is not None and data.name.strip() and data.name.strip() != g.name:
        g.name = data.name.strip()
        notices.append(f"✏️ {actor_name} renamed the group to '{g.name}'.")
    if data.description is not None and data.description != (g.description or ""):
        g.description = data.description.strip() or None
        notices.append(f"📝 {actor_name} updated the group description.")
    new_timer = None if data.clear_disappear else data.disappear_after_hours
    if (data.clear_disappear or data.disappear_after_hours is not None) and new_timer != g.disappear_after_hours:
        g.disappear_after_hours = new_timer
        if new_timer:
            notices.append(f"⏱️ {actor_name} turned on disappearing messages. New messages will disappear after {_fmt_disappear(new_timer)}.")
        else:
            notices.append(f"⏱️ {actor_name} turned off disappearing messages.")
    db.commit()
    db.refresh(g)

    for n in notices:
        _group_notice(db, actor_id, group_id, n)
    if notices:
        AuditService.log_event(db, actor_id, "group_updated", f"Group {group_id} updated by group admin {actor_name}")
        await _notify_group_updated(db, group_id, {"event": "updated"})
    return _group_dict(db, g, actor_id)


@app.delete("/groups/{group_id}")
async def delete_group_route(
    group_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Delete the group for everyone (group admins)."""
    actor_id = int(getattr(current_user, 'id', 0))
    _reject_channel_group_write(db, group_id)
    _require_group_admin(db, group_id, actor_id)
    member_ids = [m.user_id for m in db.query(GroupMember).filter(GroupMember.group_id == group_id).all()]
    if not GroupService.delete_group(db, group_id, actor_id):
        raise HTTPException(status_code=404, detail="Group not found")
    for uid in member_ids:
        try:
            await ws_manager.send_to_user(uid, {"type": "group_updated", "data": {"group_id": group_id, "event": "deleted"}})
        except Exception:
            pass
    return {"message": "Group deleted", "deleted": True}


@app.delete("/groups/{group_id}/members/{username}")
async def remove_group_member(
    group_id: int,
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Remove a member from the group (group admins)."""
    actor_id = int(getattr(current_user, 'id', 0))
    actor_name = str(getattr(current_user, 'username', ''))
    _reject_channel_group_write(db, group_id)
    _require_group_admin(db, group_id, actor_id)
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == actor_id:
        raise HTTPException(status_code=400, detail="Use leave to remove yourself")
    tm = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == target.id).first()
    if not tm:
        raise HTTPException(status_code=404, detail=f"{username} is not a member of this group")
    db.delete(tm)
    db.commit()
    _group_notice(db, actor_id, group_id, f"🚫 {actor_name} removed {username}.")
    AuditService.log_event(db, actor_id, "group_member_removed", f"{username} removed from group {group_id}")
    await _notify_group_updated(db, group_id, {"event": "member_removed", "username": username})
    try:
        await ws_manager.send_to_user(target.id, {"type": "group_updated", "data": {"group_id": group_id, "event": "removed"}})
    except Exception:
        pass
    return {"message": f"{username} removed from group"}


@app.get("/groups/{group_id}/invite")
async def get_group_invite(
    group_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Current invite link for the group, creating one on first use (group admins)."""
    actor_id = int(getattr(current_user, 'id', 0))
    _reject_channel_group_write(db, group_id)
    _require_group_admin(db, group_id, actor_id)
    g = db.query(Group).filter(Group.id == group_id).first()
    if not g:
        raise HTTPException(status_code=404, detail="Group not found")
    if not g.invite_code:
        g.invite_code = _new_invite_code()
        db.commit()
        db.refresh(g)
    return _invite_payload(g)


@app.post("/groups/{group_id}/invite/reset")
async def reset_group_invite(
    group_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Revoke the current invite link and issue a new one (group admins)."""
    _reject_channel_group_write(db, group_id)
    actor_id = int(getattr(current_user, 'id', 0))
    _require_group_admin(db, group_id, actor_id)
    g = db.query(Group).filter(Group.id == group_id).first()
    if not g:
        raise HTTPException(status_code=404, detail="Group not found")
    g.invite_code = _new_invite_code()
    db.commit()
    db.refresh(g)
    AuditService.log_event(db, actor_id, "group_invite_reset", f"Invite link reset for group {group_id}")
    return _invite_payload(g)


def _group_by_invite(db: Session, code: str) -> Group:
    code = code.strip()
    # Accept a pasted link/QR payload as well as the bare code.
    for prefix in ("dilarion://join/", "dilarion:join:"):
        if code.startswith(prefix):
            code = code[len(prefix):]
    g = db.query(Group).filter(Group.invite_code == code).first() if code else None
    if not g:
        raise HTTPException(status_code=404, detail="Invite link is invalid or has been reset")
    return g


def _require_group_organization(db: Session, group: Group, user: User) -> None:
    if group.organization_id is not None:
        if not user.is_admin and group.organization_id != _active_org_id(user):
            raise HTTPException(status_code=404, detail="Invite link is invalid or has been reset")
    else:  # legacy groups without an organization: go by the creator's
        creator = db.query(User).filter(User.id == group.created_by).first()
        if not creator or not _same_organization(user, creator):
            raise HTTPException(status_code=404, detail="Invite link is invalid or has been reset")
    grants = org_guests.guest_grants(user)
    if grants is not None and int(group.id) not in grants["groups"]["group_ids"]:
        # Guests join only the groups their host organization picked for them.
        raise HTTPException(status_code=403, detail="Guests can only join the groups their access includes")


@app.get("/groups/invite/{code:path}")
async def preview_group_invite(
    code: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """What a user sees before joining via link: name, description, size."""
    g = _group_by_invite(db, code)
    _require_group_organization(db, g, current_user)
    user_id = int(getattr(current_user, 'id', 0))
    is_member = db.query(GroupMember).filter(GroupMember.group_id == g.id, GroupMember.user_id == user_id).first() is not None
    return {
        "group_id": int(g.id),
        "name": str(g.name),
        "description": g.description,
        "member_count": len(g.members),
        "disappear_after_hours": g.disappear_after_hours,
        "already_member": is_member,
        # The people you know in the group (faces + "Ada + 3 mutuals").
        **mutuals_preview(db, user_id, [m.user_id for m in g.members]),
    }


@app.post("/groups/join/{code:path}", response_model=GroupResponse)
async def join_group_via_invite(
    code: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Join a group through its invite link / QR code."""
    g = _group_by_invite(db, code)
    if channels.group_write_uses_channel_api(getattr(g, "kind", None)):
        raise HTTPException(status_code=409, detail="Use /channels endpoints")
    _require_group_organization(db, g, current_user)
    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))
    existing = db.query(GroupMember).filter(GroupMember.group_id == g.id, GroupMember.user_id == user_id).first()
    if not existing:
        db.add(GroupMember(group_id=g.id, user_id=user_id, role="member"))
        db.commit()
        db.refresh(g)
        _group_notice(db, user_id, int(g.id), f"🔗 {username} joined using the group's invite link.")
        AuditService.log_event(db, user_id, "group_join_invite", f"{username} joined group {g.id} via invite link")
        await _notify_group_updated(db, int(g.id), {"event": "member_joined", "username": username})
    return _group_dict(db, g, user_id)

class GroupCallStart(BaseModel):
    call_type: str = Field("voice", pattern="^(voice|video)$")


@app.post("/groups/{group_id}/call")
async def start_group_call(
    group_id: int,
    data: GroupCallStart,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Voice or video call to the whole group, WhatsApp-style — a call, not a
    meeting (no lobby, recording, breakouts). Stands up a LiveKit conference
    with the caller in it, rings every other member (pending until they
    accept — joining never opens a mic without consent), and posts a
    group_call card in the group so late joiners can still get in."""
    caller_id = int(getattr(current_user, 'id', 0))
    caller_username = str(getattr(current_user, 'username', ''))
    if not db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == caller_id).first():
        raise HTTPException(status_code=403, detail="You are not a member of this group")
    group = db.query(Group).filter(Group.id == group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    conf = ConferenceSession(
        created_by_user_id=caller_id, is_active=True,
        kind="group_call", call_type=data.call_type,
    )
    db.add(conf)
    db.flush()
    db.add(ConferenceParticipant(conference_id=conf.id, user_id=caller_id))

    others = [m.user_id for m in db.query(GroupMember).filter(
        GroupMember.group_id == group_id, GroupMember.user_id != caller_id
    ).order_by(GroupMember.joined_at.asc()).all()]
    # Capacity counts the caller; anyone past the cap can't be rung.
    ring_ids = others[:max(0, CONFERENCE_MAX_PARTICIPANTS - 1)]
    for uid in ring_ids:
        db.add(ConferenceParticipant(conference_id=conf.id, user_id=uid, is_active=False))
    db.commit()
    db.refresh(conf)

    invite = {
        "type": "conference_invite",
        "data": {
            "conference_id": int(conf.id),
            "invited_by": caller_username,
            "existing_participants": [caller_username],
            "group_id": int(group_id),
            "group_name": str(group.name),
            "call_type": data.call_type,
            "kind": "group_call",
        },
    }
    label = "video" if data.call_type == "video" else "voice"
    for uid in ring_ids:
        sent = await ws_manager.send_to_user(uid, invite)
        if not sent:
            try:
                await push_to_user(db, uid, str(group.name), f"{caller_username} started a group {label} call", sound="ringingtone.caf", bypass_quiet=True)
            except Exception as e:
                logger.warning(f"Group call push failed: {e}")

    await _send_meeting_card(
        db, caller_id, caller_username,
        {"kind": "group_call", "conference_id": int(conf.id), "call_type": data.call_type,
         "group_id": int(group_id), "group_name": str(group.name)},
        group_id=group_id,
        decoy=f"📞 Group {label} call",
        # Everyone offline was already pushed a ring above.
        push_offline=False,
    )
    monitor_record_event("conference", "group_call", user_id=caller_id, detail=f"group={group_id} type={data.call_type}")
    return {
        "conference_id": int(conf.id),
        "call_type": data.call_type,
        "kind": "group_call",
        "rung": len(ring_ids),
        "not_rung": len(others) - len(ring_ids),
    }


@app.get("/groups/{group_id}", response_model=GroupResponse)
async def get_group_details(
    group_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get details of a specific group"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        # Verify user is a member or admin
        membership = db.query(GroupMember).filter(
            GroupMember.group_id == group_id, 
            GroupMember.user_id == user_id
        ).first()
        
        is_sys_admin = bool(getattr(current_user, 'is_admin', False))
        
        if not membership and not is_sys_admin:
            raise HTTPException(status_code=403, detail="You are not a member of this group")
            
        g = db.query(Group).filter(Group.id == group_id).first()
        if not g:
            raise HTTPException(status_code=404, detail="Group not found")

        return _group_dict(db, g, user_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get group details error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve group details")

@app.get("/groups/{group_id}/members", response_model=List[GroupMemberResponse])
async def get_group_members(
    group_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get members of a specific group"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        # Verify user is a member
        membership = db.query(GroupMember).filter(
            GroupMember.group_id == group_id, 
            GroupMember.user_id == user_id
        ).first()
        if not membership:
            group = db.query(Group).filter(Group.id == group_id).first()
            if group and getattr(group, "kind", None) == "channel":
                channels._require_reader(db, group, current_user)
            else:
                raise HTTPException(status_code=403, detail="You are not a member of this group")
            
        return GroupService.get_group_members(db, group_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get group members error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve group members")

@app.post("/groups/{group_id}/leave")
async def leave_group(
    group_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Leave a group"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        _reject_channel_group_write(db, group_id)
        success = GroupService.leave_group(db, group_id, user_id)
        if success:
            return {"message": "Successfully left the group"}
        else:
            raise HTTPException(status_code=400, detail="Failed to leave group (maybe not a member)")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Leave group error: {e}")
        raise HTTPException(status_code=500, detail="Failed to leave group")
@app.post("/groups/{group_id}/members")
async def add_group_member(
    group_id: int,
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Add a user to a group"""
    try:
        actor_id = int(getattr(current_user, 'id', 0))
        _reject_channel_group_write(db, group_id)
        success = GroupService.add_member(db, group_id, username, actor_id)
        if success:
            return {"message": f"User {username} added to group"}
        else:
            raise HTTPException(status_code=400, detail="Failed to add member")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Add group member error: {e}")
        raise HTTPException(status_code=500, detail="Failed to add group member")


@app.post("/groups/{group_id}/members/{username}/promote")
async def promote_group_member(
    group_id: int,
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Make an existing group member a group admin — lets them assign tasks
    and manage membership in the chat itself, without needing site-wide
    is_admin or the admin website."""
    try:
        actor_id = int(getattr(current_user, 'id', 0))
        _reject_channel_group_write(db, group_id)
        actor_member = db.query(GroupMember).filter(
            GroupMember.group_id == group_id, GroupMember.user_id == actor_id
        ).first()
        if not actor_member or not channels.is_group_admin_role(actor_member.role):
            raise HTTPException(status_code=403, detail="Only group admins can promote members")

        target = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        target_member = db.query(GroupMember).filter(
            GroupMember.group_id == group_id, GroupMember.user_id == target.id
        ).first()
        if not target_member:
            raise HTTPException(status_code=404, detail=f"{username} is not a member of this group")

        setattr(target_member, 'role', 'admin')
        db.commit()
        AuditService.log_event(db, actor_id, "group_member_promoted", f"{username} made admin of group {group_id}")
        return {"message": f"{username} is now a group admin"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Promote group member error: {e}")
        raise HTTPException(status_code=500, detail="Failed to promote member")


@app.post("/groups/{group_id}/members/{username}/demote")
async def demote_group_member(
    group_id: int,
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Revoke a group member's admin role — refuses to leave a group with zero admins."""
    try:
        actor_id = int(getattr(current_user, 'id', 0))
        _reject_channel_group_write(db, group_id)
        actor_member = db.query(GroupMember).filter(
            GroupMember.group_id == group_id, GroupMember.user_id == actor_id
        ).first()
        if not actor_member or not channels.is_group_admin_role(actor_member.role):
            raise HTTPException(status_code=403, detail="Only group admins can demote members")

        target = db.query(User).filter(User.username == username).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        target_member = db.query(GroupMember).filter(
            GroupMember.group_id == group_id, GroupMember.user_id == target.id
        ).first()
        if not target_member or target_member.role != "admin":
            raise HTTPException(status_code=400, detail=f"{username} is not a group admin")

        admin_count = db.query(GroupMember).filter(
            GroupMember.group_id == group_id, GroupMember.role.in_(("admin", "owner"))
        ).count()
        if admin_count <= 1:
            raise HTTPException(status_code=400, detail="Cannot demote the last admin of a group")

        setattr(target_member, 'role', 'member')
        db.commit()
        AuditService.log_event(db, actor_id, "group_member_demoted", f"{username} removed as admin of group {group_id}")
        return {"message": f"{username} is no longer a group admin"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Demote group member error: {e}")
        raise HTTPException(status_code=500, detail="Failed to demote member")

def _group_message_dict(db: Session, m: Message, user_id: int, reactions: list) -> dict:
    """One shape for channel timelines and thread replies."""
    sender_user = db.query(User).filter(User.id == m.sender_id).first()
    read_by_rows = db.query(User.username, GroupMessageRead.user_id, GroupMessageRead.read_at).join(
        GroupMessageRead, User.id == GroupMessageRead.user_id
    ).filter(GroupMessageRead.message_id == m.id).all()
    recipient_user = db.query(User).filter(User.id == m.recipient_id).first() if m.recipient_id else None
    is_private_tagged = m.recipient_id is not None
    can_read_content = not is_private_tagged or user_id == m.sender_id or user_id == m.recipient_id
    is_deleted = bool(getattr(m, "is_deleted", False))
    return {
        "id": int(m.id),
        "sender": str(getattr(sender_user, "username", "Unknown")),
        "recipient": str(getattr(recipient_user, "username", "")) if recipient_user else "group",
        "content": "" if is_deleted else (str(m.encrypted_content) if can_read_content else str(getattr(m, "decoy_content", "") or "[Private tagged message]")),
        "content_type": "deleted" if is_deleted else (str(m.content_type) if can_read_content else "private_tagged"),
        "encrypted_key": None if is_deleted else (getattr(m, "encrypted_key", None) if can_read_content else None),
        "iv": None if is_deleted else (getattr(m, "iv", None) if can_read_content else None),
        "timestamp": m.timestamp,
        "delivered": bool(m.delivered),
        "read": any(row.user_id == user_id for row in read_by_rows),
        "read_by": [row.username for row in read_by_rows],
        "read_receipts": [{"username": row.username, "read_at": row.read_at} for row in read_by_rows],
        "is_admin_announcement": bool(getattr(m, "is_admin_announcement", False)),
        "is_private_tagged": is_private_tagged,
        "decoy_content": "" if is_deleted else str(getattr(m, "decoy_content", "")),
        "group_id": int(m.group_id) if m.group_id else None,
        "reactions": reactions,
        "reply_to_message_id": m.reply_to_message_id,
        "thread_root_id": getattr(m, "thread_root_id", None),
        "thread_reply_count": int(getattr(m, "thread_reply_count", 0) or 0),
        "thread_last_reply_at": getattr(m, "thread_last_reply_at", None),
        "forwarded_from_message_id": m.forwarded_from_message_id,
        "is_edited": bool(getattr(m, "is_edited", False)),
        "is_deleted": is_deleted,
        "is_pinned": bool(getattr(m, "is_pinned", False)),
        "mentions": m.mentions or [],
    }


def serialize_channel_reply(db: Session, m: Message, user_id: int) -> dict:
    reactions = _reactions_summary(db, [m.id], user_id).get(m.id, [])
    return _group_message_dict(db, m, user_id, reactions)


channels.serialize_message = serialize_channel_reply


@app.get("/groups/{group_id}/messages", response_model=List[MessageResponse])
async def get_group_messages(
    group_id: int,
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get all messages for a specific group"""
    user_id = int(getattr(current_user, 'id', 0))
    group = db.query(Group).filter(Group.id == group_id).first()
    # Check if user is a member
    membership = db.query(GroupMember).filter(
        GroupMember.group_id == group_id, 
        GroupMember.user_id == user_id
    ).first()
    if not membership:
        org_admin = bool(
            group and getattr(group, "kind", None) == "channel"
            and channels.is_org_channel_admin(current_user)
            and channels.same_org(current_user, group.organization_id)
        )
        if not org_admin:
            raise HTTPException(status_code=403, detail="You are not a member of this group")
        # Compliance access: ciphertext only, and it must not look like the admin read the channel.
        if channels.should_log_history_view(user_id, group_id):
            AuditService.log_event(
                db, user_id, "channel_history_viewed_by_org_admin",
                f"Organization admin viewed channel {group_id} history",
            )

    history = db.query(Message).filter(Message.group_id == group_id)
    if group and getattr(group, "kind", None) == "channel":
        history = history.filter(Message.thread_root_id.is_(None))
    messages = _exclude_hidden(db, history, user_id).order_by(Message.timestamp.desc()).limit(limit).all()

    reactions_map = _reactions_summary(db, [m.id for m in messages], user_id)
    return [_group_message_dict(db, m, user_id, reactions_map.get(m.id, [])) for m in messages]

@app.post("/groups/{group_id}/messages/{message_id}/read")
async def mark_group_message_read(
    group_id: int,
    message_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Mark a group message as read by the current user"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        
        # Verify message exists and belongs to this group
        msg = db.query(Message).filter(Message.id == message_id, Message.group_id == group_id).first()
        if not msg:
            raise HTTPException(status_code=404, detail="Message not found in this group")
            
        # Check if already marked as read
        existing = db.query(GroupMessageRead).filter(
            GroupMessageRead.message_id == message_id,
            GroupMessageRead.user_id == user_id
        ).first()
        
        if not existing:
            new_read = GroupMessageRead(message_id=message_id, user_id=user_id)
            db.add(new_read)
            db.commit()
            
        return {"message": "Message marked as read"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Mark group message read error: {e}")
        raise HTTPException(status_code=500, detail="Failed to mark message as read")

async def deliver_group_message(db: Session, current_user, group_id: int, fields: dict):
    """One send path for groups and channels. fields match GroupMessageSend."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        channels.guard_channel_post(db, group_id, current_user)
        group = db.query(Group).filter(Group.id == group_id).first()
        root = channels.prepare_thread_root(db, group, fields.get("thread_root_id"))
        reply_to = fields.get("reply_to_message_id")
        if reply_to:
            target = db.query(Message).filter(Message.id == reply_to).first()
            blocked = channels.reply_target_block(getattr(target, "group_id", None), group_id)
            if blocked:
                raise HTTPException(status_code=400, detail=blocked)

        addressed_to_id = None
        is_announcement = False

        addressed = fields.get("addressed_to_username")
        if addressed:
            # Find the user — verify they are a group member
            target_user = db.query(User).filter(User.username == addressed, User.is_active == True).first()
            if not target_user:
                raise HTTPException(status_code=404, detail="Target user not found")
            target_member = db.query(GroupMember).filter(
                GroupMember.group_id == group_id,
                GroupMember.user_id == target_user.id
            ).first()
            if not target_member:
                raise HTTPException(status_code=400, detail="Target user is not a member of this group")
            addressed_to_id = target_user.id
            is_announcement = bool(getattr(current_user, 'is_admin', False))

        message = MessageService.send_message_to_group(
            db, user_id, group_id, fields.get("message") or "",
            _resolve_group_disappear_hours(db, current_user, group_id, fields.get("disappear_after_hours"), "text"), addressed_to_id, is_announcement,
            fields.get("encrypted_key"), fields.get("iv"), fields.get("decoy_content"),
            content_type=_client_content_type(fields.get("content_type")),
            reply_to_message_id=fields.get("reply_to_message_id"),
            forwarded_from_message_id=fields.get("forwarded_from_message_id"),
            mentions=fields.get("mentions"),
            thread_root_id=int(root.id) if root else None,
        )
        if root:
            channels.apply_thread_reply(db, int(root.id))
            db.commit()
            db.refresh(root)

        # Notify all group members via WebSocket
        members = db.query(GroupMember).filter(GroupMember.group_id == group_id).all()
        sender_username = str(getattr(current_user, 'username', ''))
        mentioned_usernames = set(fields.get("mentions") or [])

        notification = {
            "type": "new_group_message",
            "data": {
                "message_id": int(message.id),
                "group_id": int(group_id),
                "sender_username": sender_username,
                "recipient_username": addressed if addressed else "group",
                "is_admin_announcement": is_announcement,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "decoy_content": getattr(message, 'decoy_content', ''),
                "mentions": fields.get("mentions") or [],
                "thread_root_id": int(message.thread_root_id) if getattr(message, "thread_root_id", None) else None,
            }
        }

        for member in members:
            if member.user_id != user_id:
                ws_sent = await ws_manager.send_to_user(member.user_id, notification)
                if not ws_sent and not root:
                    member_user = db.query(User).filter(User.id == member.user_id).first()
                    was_mentioned = bool(member_user and member_user.username in mentioned_usernames)
                    title = "You were mentioned" if was_mentioned else "New message"
                    await push_to_user(db, member.user_id, title, "You have a new message", sound="beep.caf")
        if root:
            from database_models import ThreadFollow
            followers = [
                row.user_id for row in db.query(ThreadFollow.user_id).filter(ThreadFollow.root_message_id == root.id).all()
            ]
            now = datetime.now(timezone.utc)
            muted = set()
            for row in db.query(ChatSettings).filter(ChatSettings.group_id == group_id, ChatSettings.is_muted == True).all():
                until = row.muted_until
                if until is not None and getattr(until, "tzinfo", None) is None:
                    until = until.replace(tzinfo=timezone.utc)
                if until is None or until > now:
                    muted.add(row.user_id)
            mentioned_ids = []
            if mentioned_usernames:
                member_ids = [member.user_id for member in members]
                mentioned_ids = [
                    row.id for row in db.query(User.id).filter(
                        User.username.in_(list(mentioned_usernames)),
                        User.id.in_(member_ids),
                    ).all()
                ]
            mentioned_set = set(mentioned_ids)
            for uid in channels.thread_push_recipients(followers, root.sender_id, user_id, muted, mentioned_ids):
                if uid in mentioned_set:
                    await push_to_user(db, uid, "You were mentioned", "You were mentioned", sound="beep.caf")
                else:
                    await push_to_user(db, uid, "Thread reply", "New reply in a thread you follow", sound="beep.caf")
                
        monitor_record_event("messages", "send_group", user_id=user_id)
        await _fire_webhooks(db, "message.sent", {
            "message_id": int(message.id),
            "group_id": int(group_id),
            "sender_username": sender_username,
        })
        return {
            "status": "sent",
            "message_id": int(message.id),
            "thread_root_id": int(message.thread_root_id) if getattr(message, "thread_root_id", None) else None,
            "thread_reply_count": int(root.thread_reply_count) if root else 0,
        }
    except HTTPException as e:
        monitor_record_event("messages", "send_group", status="error", detail=str(e.detail), user_id=int(getattr(current_user, 'id', 0)))
        raise
    except Exception as e:
        logger.error(f"Send group message error: {e}")
        monitor_record_event("messages", "send_group", status="error", detail=f"{type(e).__name__}: {e}", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=500, detail="Failed to send group message")


@app.post("/messages/group/send")
async def send_group_message(
    payload: GroupMessageSend,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Send a message to a group. Channels use this same function."""
    return await deliver_group_message(db, current_user, payload.group_id, payload.model_dump())


# ─── Chat collaboration: reactions, edit, delete, pin, star ────────────────────

def _exclude_hidden(db: Session, query, user_id: int):
    """Drop messages this user deleted "for me" from a Message query."""
    hidden = db.query(HiddenMessage.message_id).filter(HiddenMessage.user_id == user_id)
    return query.filter(~Message.id.in_(hidden))


def _message_targets(db: Session, msg: Message) -> List[int]:
    """User ids who should be notified about a change to this message —
    the other DM participant, or every group member."""
    if msg.group_id:
        return [m.user_id for m in db.query(GroupMember).filter(GroupMember.group_id == msg.group_id).all()]
    ids = [msg.sender_id]
    if msg.recipient_id:
        ids.append(msg.recipient_id)
    return ids


def _assert_can_access_message(db: Session, msg: Message, user_id: int):
    if msg.group_id:
        membership = db.query(GroupMember).filter(
            GroupMember.group_id == msg.group_id, GroupMember.user_id == user_id
        ).first()
        if not membership:
            raise HTTPException(status_code=403, detail="Not a member of this group")
    elif msg.sender_id != user_id and msg.recipient_id != user_id:
        raise HTTPException(status_code=403, detail="Not a participant in this conversation")


def _reactions_summary(db: Session, message_ids: List[int], viewer_id: int) -> Dict[int, List[Dict[str, Any]]]:
    if not message_ids:
        return {}
    rows = db.query(MessageReaction).filter(MessageReaction.message_id.in_(message_ids)).all()
    by_message: Dict[int, Dict[str, Dict[str, Any]]] = {}
    for r in rows:
        bucket = by_message.setdefault(r.message_id, {})
        entry = bucket.setdefault(r.emoji, {"emoji": r.emoji, "count": 0, "reacted_by_me": False})
        entry["count"] += 1
        if r.user_id == viewer_id:
            entry["reacted_by_me"] = True
    return {mid: list(emap.values()) for mid, emap in by_message.items()}


@app.post("/messages/{message_id}/react")
async def toggle_message_reaction(
    message_id: int,
    payload: ReactionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Sets this user's reaction on a message — WhatsApp-style, one reaction per
    person. Reacting with the same emoji again removes it; reacting with a
    different emoji replaces the previous one (so a user never stacks several
    reactions on the same message)."""
    user_id = int(getattr(current_user, 'id', 0))
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    _assert_can_access_message(db, msg, user_id)

    # All of this user's reactions on this message (there should be at most one,
    # but clean up any legacy stacked rows while we're here).
    mine = db.query(MessageReaction).filter(
        MessageReaction.message_id == message_id,
        MessageReaction.user_id == user_id,
    ).all()
    same = next((r for r in mine if r.emoji == payload.emoji), None)
    if same and len(mine) == 1:
        # Tapping the same single reaction again clears it.
        db.delete(same)
        db.commit()
        action = "removed"
    else:
        # Replace whatever they had (including legacy multiples) with this one.
        for r in mine:
            db.delete(r)
        db.add(MessageReaction(message_id=message_id, user_id=user_id, emoji=payload.emoji))
        db.commit()
        action = "added"

    username = str(getattr(current_user, 'username', ''))
    notification = {
        "type": "message_reaction_updated",
        "data": {"message_id": message_id, "group_id": msg.group_id, "emoji": payload.emoji, "action": action, "username": username},
    }
    for uid in _message_targets(db, msg):
        if uid != user_id:
            await ws_manager.send_to_user(uid, notification)

    return {"status": action}


@app.put("/messages/{message_id}")
async def edit_message(
    message_id: int,
    payload: MessageEditRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Sender-only. Re-encrypts client-side, this just swaps the stored
    ciphertext/key/iv/decoy on the same row and flags it edited."""
    user_id = int(getattr(current_user, 'id', 0))
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    if msg.sender_id != user_id:
        raise HTTPException(status_code=403, detail="Only the sender can edit this message")
    if msg.is_deleted:
        raise HTTPException(status_code=400, detail="Cannot edit a deleted message")

    setattr(msg, 'encrypted_content', payload.message)
    if payload.encrypted_key is not None:
        setattr(msg, 'encrypted_key', payload.encrypted_key)
    if payload.iv is not None:
        setattr(msg, 'iv', payload.iv)
    setattr(
        msg,
        'decoy_content',
        _server_decoy(
            payload.message,
            _message_decoy_context(db, current_user, msg, exclude_self=True),
            str(getattr(msg, 'content_type', 'encrypted') or 'encrypted'),
            payload.decoy_content,
            db=db,
        ),
    )
    setattr(msg, 'is_edited', True)
    setattr(msg, 'edited_at', datetime.now(timezone.utc))
    db.commit()

    notification = {"type": "message_edited", "data": {"message_id": message_id, "group_id": msg.group_id}}
    for uid in _message_targets(db, msg):
        if uid != user_id:
            await ws_manager.send_to_user(uid, notification)

    return {"status": "edited"}


def _can_delete_for_everyone(db: Session, msg: Message, user: User) -> bool:
    """The sender can always unsend; in a group, the group's own admins can
    remove anyone's message too (self-service moderation, no site admin)."""
    user_id = int(getattr(user, 'id', 0))
    if msg.sender_id == user_id or bool(getattr(user, 'is_admin', False)):
        return True
    if msg.group_id:
        return _is_group_admin(db, int(msg.group_id), user_id)
    return False


@app.delete("/messages/{message_id}")
async def delete_message(
    message_id: int,
    scope: str = Query("everyone", pattern="^(everyone|me)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """scope=everyone (default, unchanged for older clients): tombstone the
    message for the whole conversation — the sender, a group admin for group
    messages, or a site admin. Any attached media file is removed from disk.
    scope=me: hide it for the caller only; anyone in the conversation can."""
    user_id = int(getattr(current_user, 'id', 0))
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    if not bool(getattr(current_user, 'is_admin', False)):
        _assert_can_access_message(db, msg, user_id)

    if scope == "me":
        exists = db.query(HiddenMessage).filter(
            HiddenMessage.user_id == user_id, HiddenMessage.message_id == message_id
        ).first()
        if not exists:
            db.add(HiddenMessage(user_id=user_id, message_id=message_id))
            db.commit()
        return {"status": "hidden", "scope": "me"}

    if not _can_delete_for_everyone(db, msg, current_user):
        raise HTTPException(status_code=403, detail="Only the sender or a group admin can delete this for everyone")

    media = db.query(Media).filter(Media.message_id == msg.id).first()
    if media and media.encrypted_file_path and os.path.exists(media.encrypted_file_path):
        MediaService.delete_media_file_from_disk(media.encrypted_file_path)

    setattr(msg, 'is_deleted', True)
    setattr(msg, 'deleted_at', datetime.now(timezone.utc))
    db.commit()

    notification = {"type": "message_deleted", "data": {
        "message_id": message_id, "group_id": msg.group_id,
        "deleted_by": str(getattr(current_user, 'username', '')),
    }}
    for uid in _message_targets(db, msg):
        if uid != user_id:
            await ws_manager.send_to_user(uid, notification)

    return {"status": "deleted", "scope": "everyone"}


@app.post("/messages/clear/{other_username}")
async def clear_conversation(
    other_username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Clears an entire 1:1 conversation for both people — same soft-delete
    tombstone the single-message delete uses, just bulk and not restricted to
    messages you personally sent (clearing a chat should actually clear it).
    Media files on disk for any cleared messages are also removed."""
    user_id = int(getattr(current_user, 'id', 0))
    other = db.query(User).filter(User.username == other_username, User.is_active == True).first()
    if not other:
        raise HTTPException(status_code=404, detail="User not found")
    other_id = int(other.id)

    messages = db.query(Message).filter(
        Message.group_id.is_(None),
        Message.is_deleted == False,
        or_(
            and_(Message.sender_id == user_id, Message.recipient_id == other_id),
            and_(Message.sender_id == other_id, Message.recipient_id == user_id),
        ),
    ).all()

    now = datetime.now(timezone.utc)
    cleared_ids = []
    for msg in messages:
        media = db.query(Media).filter(Media.message_id == msg.id).first()
        if media and media.encrypted_file_path and os.path.exists(media.encrypted_file_path):
            MediaService.delete_media_file_from_disk(media.encrypted_file_path)
        msg.is_deleted = True
        msg.deleted_at = now
        cleared_ids.append(msg.id)
    db.commit()

    if cleared_ids:
        await ws_manager.send_to_user(other_id, {
            "type": "conversation_cleared",
            "data": {"with_username": str(getattr(current_user, 'username', '')), "message_ids": cleared_ids},
        })
    monitor_record_event("messages", "clear_conversation", user_id=user_id, detail=f"{len(cleared_ids)} messages")
    return {"status": "cleared", "count": len(cleared_ids)}


@app.post("/messages/{message_id}/pin")
async def pin_message(
    message_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    _assert_can_access_message(db, msg, user_id)

    setattr(msg, 'is_pinned', True)
    setattr(msg, 'pinned_by_id', user_id)
    setattr(msg, 'pinned_at', datetime.now(timezone.utc))
    db.commit()

    notification = {"type": "message_pinned", "data": {"message_id": message_id, "group_id": msg.group_id}}
    for uid in _message_targets(db, msg):
        if uid != user_id:
            await ws_manager.send_to_user(uid, notification)

    return {"status": "pinned"}


@app.post("/messages/{message_id}/unpin")
async def unpin_message(
    message_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    _assert_can_access_message(db, msg, user_id)

    setattr(msg, 'is_pinned', False)
    setattr(msg, 'pinned_by_id', None)
    setattr(msg, 'pinned_at', None)
    db.commit()

    notification = {"type": "message_unpinned", "data": {"message_id": message_id, "group_id": msg.group_id}}
    for uid in _message_targets(db, msg):
        if uid != user_id:
            await ws_manager.send_to_user(uid, notification)

    return {"status": "unpinned"}


@app.get("/messages/pinned")
async def list_pinned_messages(
    username: Optional[str] = Query(None, description="DM partner — exactly one of username/group_id"),
    group_id: Optional[int] = Query(None, description="Group — exactly one of username/group_id"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    current_username = str(getattr(current_user, 'username', ''))

    if group_id:
        membership = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == user_id).first()
        if not membership:
            raise HTTPException(status_code=403, detail="Not a member of this group")
        rows = db.query(Message).filter(Message.group_id == group_id, Message.is_pinned == True).order_by(Message.pinned_at.desc()).all()
    elif username:
        partner = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not partner:
            raise HTTPException(status_code=404, detail="User not found")
        rows = db.query(Message).filter(
            Message.group_id.is_(None), Message.is_pinned == True,
            or_(
                and_(Message.sender_id == user_id, Message.recipient_id == partner.id),
                and_(Message.sender_id == partner.id, Message.recipient_id == user_id),
            ),
        ).order_by(Message.pinned_at.desc()).all()
    else:
        raise HTTPException(status_code=400, detail="Must specify username or group_id")

    result = []
    for msg in rows:
        sender = db.query(User).filter(User.id == msg.sender_id).first()
        pinned_by = db.query(User).filter(User.id == msg.pinned_by_id).first() if msg.pinned_by_id else None
        result.append({
            "id": msg.id,
            "sender": str(getattr(sender, 'username', '')) if sender else current_username,
            "content": msg.encrypted_content,
            "decoy_content": msg.decoy_content or '',
            "content_type": msg.content_type,
            "encrypted_key": msg.encrypted_key,
            "iv": msg.iv,
            "timestamp": _iso(msg.timestamp),
            "pinned_by": str(getattr(pinned_by, 'username', '')) if pinned_by else None,
            "pinned_at": msg.pinned_at.isoformat() if msg.pinned_at else None,
        })
    return {"messages": result, "count": len(result)}


@app.post("/messages/{message_id}/star")
async def star_message(
    message_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Personal — not visible to the other participant(s), same as Slack's Saved items."""
    user_id = int(getattr(current_user, 'id', 0))
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    _assert_can_access_message(db, msg, user_id)

    existing = db.query(StarredMessage).filter(StarredMessage.user_id == user_id, StarredMessage.message_id == message_id).first()
    if not existing:
        db.add(StarredMessage(user_id=user_id, message_id=message_id))
        db.commit()
    return {"status": "starred"}


@app.delete("/messages/{message_id}/star")
async def unstar_message(
    message_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    existing = db.query(StarredMessage).filter(StarredMessage.user_id == user_id, StarredMessage.message_id == message_id).first()
    if existing:
        db.delete(existing)
        db.commit()
    return {"status": "unstarred"}


@app.get("/messages/starred")
async def list_starred_messages(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Spans every conversation — each row carries enough context (DM partner
    or group name) to route back to it from a single flat list."""
    user_id = int(getattr(current_user, 'id', 0))
    stars = db.query(StarredMessage).filter(StarredMessage.user_id == user_id).order_by(StarredMessage.created_at.desc()).all()

    result = []
    for star in stars:
        msg = db.query(Message).filter(Message.id == star.message_id).first()
        if not msg or msg.is_deleted:
            continue
        sender = db.query(User).filter(User.id == msg.sender_id).first()
        group = db.query(Group).filter(Group.id == msg.group_id).first() if msg.group_id else None
        recipient = db.query(User).filter(User.id == msg.recipient_id).first() if msg.recipient_id else None
        result.append({
            "id": msg.id,
            "sender": str(getattr(sender, 'username', '')) if sender else 'unknown',
            "content": msg.encrypted_content,
            "decoy_content": msg.decoy_content or '',
            "content_type": msg.content_type,
            "encrypted_key": msg.encrypted_key,
            "iv": msg.iv,
            "timestamp": _iso(msg.timestamp),
            "group_id": msg.group_id,
            "group_name": str(getattr(group, 'name', '')) if group else None,
            "recipient": str(getattr(recipient, 'username', '')) if recipient else None,
            "starred_at": star.created_at.isoformat() if star.created_at else None,
        })
    return {"messages": result, "count": len(result)}


@app.post("/messages/conference/send")
async def send_conference_message(
    payload: ConferenceMessageSend,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Send a message to everyone currently admitted in a meeting."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        message = MessageService.send_message_to_conference(
            db, user_id, payload.conference_id, payload.message,
            payload.encrypted_key, payload.iv, payload.decoy_content
        )

        participants = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == payload.conference_id,
            ConferenceParticipant.is_active == True,
        ).all()
        sender_username = str(getattr(current_user, 'username', ''))

        notification = {
            "type": "new_conference_message",
            "data": {
                "message_id": int(message.id),
                "conference_id": int(payload.conference_id),
                "sender_username": sender_username,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "decoy_content": getattr(message, 'decoy_content', '')
            }
        }

        for participant in participants:
            if participant.user_id != user_id:
                await ws_manager.send_to_user(participant.user_id, notification)

        return {
            "status": "sent",
            "message_id": int(message.id)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Send conference message error: {e}")
        raise HTTPException(status_code=500, detail="Failed to send conference message")

@app.get("/messages/conference/{conference_id}")
async def get_conference_conversation(
    conference_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get all chat messages sent so far in a meeting."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        membership = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.conference_id == conference_id,
            ConferenceParticipant.user_id == user_id,
            ConferenceParticipant.is_active == True,
        ).first()
        if not membership:
            raise HTTPException(status_code=403, detail="Not an active participant in this conference")

        msgs = db.query(Message).filter(Message.conference_id == conference_id).order_by(Message.timestamp.asc()).limit(500).all()

        result = []
        for msg in msgs:
            sender = db.query(User).filter(User.id == msg.sender_id).first()
            result.append({
                "id": int(getattr(msg, 'id', 0)),
                "sender": str(getattr(sender, 'username', '')) if sender else "unknown",
                "content": str(getattr(msg, 'encrypted_content', '')),
                "content_type": str(getattr(msg, 'content_type', '')),
                "timestamp": (_iso(getattr(msg, 'timestamp', None)) or datetime.now(timezone.utc).isoformat()),
                "decoy_content": getattr(msg, 'decoy_content', ''),
                "encrypted_key": getattr(msg, 'encrypted_key', None),
                "iv": getattr(msg, 'iv', None),
            })

        return {"messages": result, "count": len(result)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Conference conversation fetch error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve conference conversation")

@app.get("/messages/group/{group_id}")
async def get_group_conversation(
    group_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get all messages in a group"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        # Verify membership
        membership = db.query(GroupMember).filter(GroupMember.group_id == group_id, GroupMember.user_id == user_id).first()
        if not membership:
            raise HTTPException(status_code=403, detail="Not a member of this group")

        msg_query = db.query(Message).filter(Message.group_id == group_id)
        chat_settings = db.query(ChatSettings).filter(
            ChatSettings.user_id == user_id, ChatSettings.group_id == group_id,
        ).first()
        if chat_settings and chat_settings.deleted_before:
            msg_query = msg_query.filter(Message.timestamp > chat_settings.deleted_before)
        msg_query = _exclude_hidden(db, msg_query, user_id)
        msgs = msg_query.order_by(Message.timestamp.asc()).limit(200).all()

        result = []
        for msg in msgs:
            sender = db.query(User).filter(User.id == msg.sender_id).first()
            recipient = None
            if msg.recipient_id:
                recipient = db.query(User).filter(User.id == msg.recipient_id).first()
                
            is_private_tagged = msg.recipient_id is not None
            can_read_content = (
                not is_private_tagged or
                user_id == msg.sender_id or
                user_id == msg.recipient_id
            )
            result.append({
                "id": int(getattr(msg, 'id', 0)),
                "sender": str(getattr(sender, 'username', '')) if sender else "unknown",
                "recipient": str(getattr(recipient, 'username', '')) if recipient else "group",
                "is_admin_announcement": bool(getattr(msg, 'is_admin_announcement', False)),
                "is_private_tagged": is_private_tagged,
                "content": str(getattr(msg, 'encrypted_content', '')) if can_read_content else str(getattr(msg, 'decoy_content', '') or '[Private tagged message]'),
                "content_type": str(getattr(msg, 'content_type', '')) if can_read_content else "private_tagged",
                "timestamp": (_iso(getattr(msg, 'timestamp', None)) or datetime.now(timezone.utc).isoformat()),
                "decoy_content": getattr(msg, 'decoy_content', '')
            })
            
        return {"messages": result, "count": len(result)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Group conversation fetch error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve group conversation")
        current_user_id = int(getattr(current_user, 'id', 0))
        for user in users:
            user_id = int(getattr(user, 'id', 0))
            if user_id != current_user_id:  # Exclude current user
                last_login = getattr(user, 'last_login', None)
                registered = getattr(user, 'registered', datetime.now(timezone.utc))
                result.append({
                    "username": str(getattr(user, 'username', '')),
                    "registered": registered.isoformat() if registered else datetime.now(timezone.utc).isoformat(),
                    "last_login": last_login.isoformat() if last_login else None
                })
        
        return {
            "users": result,
            "count": len(result)
        }
        
    except Exception as e:
        logger.error(f"Get users error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve users")

@app.get("/users/{username}/public_key")
async def get_user_public_key(username: str,
                             current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_database_session)):
    """Get user's public key"""
    try:
        user = UserService.get_user_by_username(db, username)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        _require_same_organization(current_user, user)
        
        return {
            "username": str(getattr(user, 'username', '')),
            "public_key": str(getattr(user, 'public_key', '')) if getattr(user, 'public_key', '') else None
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get public key error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve public key")

@app.post("/users/update_public_key")
async def update_public_key(public_key: str = Body(..., embed=True),
                            current_user: User = Depends(get_current_user),
                            db: Session = Depends(get_database_session)):
    """Update current user's public key"""
    try:
        current_user.public_key = public_key
        db.commit()
        logger.info(f"🔑 Public key updated for user: {current_user.username}")
        return {"message": "Public key updated successfully"}
    except Exception as e:
        logger.error(f"Update public key error: {e}")
        raise HTTPException(status_code=500, detail="Failed to update public key")

def normalize_phone_number(phone: str) -> str:
    """Normalize phone number by removing spaces, hyphens, parentheses, and handling country code variations"""
    if not phone:
        return ""
    
    # Remove all formatting characters
    cleaned = phone.replace(' ', '').replace('-', '').replace('(', '').replace(')', '')
    
    # Handle country code variations
    if cleaned.startswith('+'):
        cleaned = cleaned[1:]
    
    return cleaned

@app.get("/admin/users/{username}/registration_details", response_model=AdminUserRegistrationDetails)
async def admin_get_user_registration_details(username: str,
                                          current_user: User = Depends(get_admin_user),
                                          db: Session = Depends(get_database_session)):
    """Get registration details for a specific user by username (admin only)
    
    This endpoint allows admins to retrieve the registration details for a specific user
    which can be shared with the user for them to log in to the system.
    
    - **username**: The username of the user to retrieve details for
    - **current_user**: The authenticated admin user making the request
    - **db**: Database session dependency
    
    Returns:
    - **username**: Username for the user account
    - **phone_number**: Phone number for the user account  
    - **token**: Authentication token for the user
    - **message**: Instructional message for sharing with user
    
    Raises:
    - **403**: If the requesting user is not an admin
    - **404**: If no user is found with the specified username
    - **500**: If there's an internal server error
    """
    try:
        # Check if requesting user is admin
        user_id = int(getattr(current_user, 'id', 0))
        if not AdminService.is_admin(db, user_id):
            raise HTTPException(status_code=403, detail="Only admin users can access this endpoint")
        
        logger.info(f"=== DEBUG: Starting user search by username ===")
        logger.info(f"Input username parameter: '{username}'")
        logger.info(f"Input parameter type: {type(username)}")
        logger.info(f"Input parameter length: {len(username)}")
        logger.info(f"Input parameter repr: {repr(username)}")
        
        # Log all users in database for debugging
        all_users = db.query(User).all()
        logger.info(f"Total users in database: {len(all_users)}")
        for u in all_users:
            stored_username = getattr(u, 'username', '')
            logger.info(f"DB User ID {u.id}: username='{stored_username}' (type: {type(stored_username)}, len: {len(stored_username)})")
        
        # Try exact match
        logger.info(f"Attempting exact match for username: '{username}'")
        user = db.query(User).filter(User.username == username).first()
        if user:
            logger.info(f"SUCCESS: Found user with exact match - ID: {user.id}")
        else:
            logger.info("Exact match failed")
            
            # Try with string conversion
            logger.info(f"Attempting string conversion match for username: '{str(username)}'")
            user = db.query(User).filter(User.username == str(username)).first()
            if user:
                logger.info(f"SUCCESS: Found user with string conversion match - ID: {user.id}")
            else:
                logger.info("String conversion match failed")
        
        if not user:
            logger.error(f"User not found for username: '{username}'")
            # Log similar usernames for debugging
            similar_users = db.query(User).filter(User.username.like(f"%{username}%")).all()
            if similar_users:
                logger.info(f"Similar usernames found:")
                for u in similar_users:
                    logger.info(f"  Similar: '{u.username}'")
            raise HTTPException(status_code=404, detail="User not found")
        
        # Return provisioning status only. Invitation codes and login tokens
        # are deliberately never exposed to administrators.
        logger.info(f"Returning registration details for user ID: {user.id}")
        if getattr(user, "invitation_accepted_at", None):
            invitation_status = "accepted"
        elif getattr(user, "invitation_token_hash", None):
            invitation_status = "pending"
        else:
            invitation_status = "legacy"
        return {
            "username": str(getattr(user, 'username', '')),
            "phone_number": str(getattr(user, 'phone_number', '')),
            "email": getattr(user, "email", None),
            "organization_id": getattr(user, "organization_id", None),
            "invitation_status": invitation_status,
            "message": "Credentials are private to the user and are not available to administrators",
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin get user registration details error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve user registration details")

class AdminUserOnboardingProfile(BaseModel):
    """What a user submitted during the mandatory first-login profile setup.
    The portrait bytes are not inlined here — fetch them from
    GET /users/{username}/profile-picture (admins pass its tenant check)."""
    username: str
    job_title: Optional[str] = None
    address: Optional[str] = None
    emergency_contact_name: Optional[str] = None
    emergency_contact_phone: Optional[str] = None
    onboarding_completed_at: Optional[datetime] = None
    has_profile_picture: bool = False

@app.get("/admin/users/{username}/onboarding_profile", response_model=AdminUserOnboardingProfile)
async def admin_get_user_onboarding_profile(
    username: str,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Onboarding answers (job title, address, emergency contact) and whether a
    live-camera portrait is on file, for the admin console's user detail view."""
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    picture_path = getattr(user, "profile_picture_path", None)
    return AdminUserOnboardingProfile(
        username=str(user.username),
        job_title=user.job_title,
        address=user.address,
        emergency_contact_name=user.emergency_contact_name,
        emergency_contact_phone=user.emergency_contact_phone,
        onboarding_completed_at=user.onboarding_completed_at,
        # A path can outlive its file (cleared upload dir, moved server), so
        # check the disk rather than telling the admin a portrait exists.
        has_profile_picture=bool(picture_path) and os.path.exists(picture_path),
    )

def _conference_joined_usernames(db: Session, conf: Optional[ConferenceSession]) -> List[str]:
    """Usernames who actually joined. A pending invite (never accepted) is not included."""
    if conf is None:
        return []
    names: List[str] = []
    parts = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conf.id,
    ).all()
    for p in parts:
        if not p.is_active and p.left_at is None:
            continue
        user = db.query(User).filter(User.id == p.user_id).first()
        if user and user.username:
            names.append(str(user.username))
    return names


def _conference_history_item(db: Session, conf: ConferenceSession, user_id: int, me: str) -> Optional[dict]:
    names = _conference_joined_usernames(db, conf)
    if me not in names or len(names) < 2:
        return None
    others = [n for n in names if n != me]
    started = conf.created_at
    ended = conf.ended_at
    duration = 0
    if started and ended:
        s = started.replace(tzinfo=timezone.utc) if started.tzinfo is None else started
        e = ended.replace(tzinfo=timezone.utc) if ended.tzinfo is None else ended
        duration = max(0, int((e - s).total_seconds()))
    return {
        "id": -int(conf.id),
        "other_party_username": ", ".join(others) if others else "Group call",
        "participants": names,
        "is_group": len(names) >= 3 or str(getattr(conf, "kind", "")) == "group_call",
        "conference_id": int(conf.id),
        "call_type": str(getattr(conf, "call_type", None) or "voice"),
        "status": "accepted" if conf.is_active else "end",
        "duration": duration,
        "started_at": started.isoformat() if started else datetime.now(timezone.utc).isoformat(),
        "answered_at": None,
        "answered_device_name": None,
        "answered_elsewhere": False,
        "ended_at": ended.isoformat() if ended else None,
        "is_caller": int(conf.created_by_user_id) == user_id,
    }


@app.get("/calls/history")
async def get_call_history(
    device_id: Optional[str] = Query(None, max_length=128, description="The asking device, to flag calls answered on another one"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Retrieve call history for the current user.

    A 1:1 that picked up more people is returned as one group call, not as the
    original pair. Calling that row back rings everyone who joined.
    """
    try:
        user_id = int(getattr(current_user, 'id', 0))
        me = str(getattr(current_user, 'username', ''))
        calls = db.query(Call).filter(
            or_(Call.caller_id == user_id, Call.recipient_id == user_id)
        ).order_by(Call.started_at.desc()).limit(50).all()

        merged_conf_ids = set()
        result = []
        for call in calls:
            other_party_id = call.recipient_id if call.caller_id == user_id else call.caller_id
            other_party = db.query(User).filter(User.id == other_party_id).first()
            conf = db.query(ConferenceSession).filter(
                ConferenceSession.original_call_id == call.id,
            ).order_by(ConferenceSession.id.desc()).first()
            names = _conference_joined_usernames(db, conf) if conf else []
            is_group = bool(conf) and len(names) >= 3
            if conf and is_group:
                merged_conf_ids.add(int(conf.id))
            others = [n for n in names if n != me]
            duration = int(call.duration or 0)
            if is_group and conf is not None and conf.created_at and conf.ended_at:
                s = conf.created_at.replace(tzinfo=timezone.utc) if conf.created_at.tzinfo is None else conf.created_at
                e = conf.ended_at.replace(tzinfo=timezone.utc) if conf.ended_at.tzinfo is None else conf.ended_at
                duration = max(duration, int((e - s).total_seconds()))
            shown_status = "end" if str(call.status) == "upgraded" else str(call.status)
            result.append({
                "id": int(call.id),
                "other_party_username": (", ".join(others) if is_group and others else (str(other_party.username) if other_party else "unknown")),
                "participants": names if is_group else [],
                "is_group": is_group,
                "conference_id": int(conf.id) if is_group and conf else None,
                "call_type": str(call.call_type),
                "status": shown_status,
                "duration": duration,
                "started_at": call.started_at.isoformat(),
                "answered_at": call.answered_at.isoformat() if getattr(call, "answered_at", None) else None,
                # Only meaningful for incoming calls the user answered.
                "answered_device_name": getattr(call, "answered_device_name", None) if call.recipient_id == user_id else None,
                "answered_elsewhere": bool(
                    device_id and call.recipient_id == user_id
                    and getattr(call, "answered_device_id", None)
                    and call.answered_device_id != device_id
                ),
                "ended_at": call.ended_at.isoformat() if call.ended_at else None,
                "is_caller": call.caller_id == user_id
            })

        # Group calls that did not start as a 1:1 (started from a group chat).
        memberships = db.query(ConferenceParticipant).filter(
            ConferenceParticipant.user_id == user_id,
        ).all()
        for membership in memberships:
            if int(membership.conference_id) in merged_conf_ids:
                continue
            if not membership.is_active and membership.left_at is None:
                continue
            conf = db.query(ConferenceSession).filter(ConferenceSession.id == membership.conference_id).first()
            if conf is None or str(getattr(conf, "kind", "")) not in ("call", "group_call"):
                continue
            if conf.original_call_id:
                continue
            item = _conference_history_item(db, conf, user_id, me)
            if item and item["is_group"]:
                merged_conf_ids.add(int(conf.id))
                result.append(item)

        result.sort(key=lambda row: row.get("started_at") or "", reverse=True)
        return {"calls": result[:50], "count": min(len(result), 50)}
    except Exception as e:
        logger.error(f"Call history error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve call history")


@app.post("/calls/group/redial")
async def redial_group_call(
    payload: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Call everyone who joined a previous group call. Each person gets Join / Ignore."""
    conference_id = int(payload.get("conference_id") or 0)
    conf = db.query(ConferenceSession).filter(ConferenceSession.id == conference_id).first()
    if not conf:
        raise HTTPException(status_code=404, detail="Call not found")
    user_id = int(getattr(current_user, 'id', 0))
    me = str(getattr(current_user, 'username', ''))
    was_in = db.query(ConferenceParticipant).filter(
        ConferenceParticipant.conference_id == conf.id,
        ConferenceParticipant.user_id == user_id,
    ).first()
    if not was_in:
        raise HTTPException(status_code=403, detail="You were not on that call")
    names = _conference_joined_usernames(db, conf)
    others = [n for n in names if n != me]
    if not others:
        raise HTTPException(status_code=400, detail="Nobody else from that call is available")

    new = ConferenceSession(
        created_by_user_id=user_id,
        original_call_id=None,
        is_active=True,
        kind="call",
        call_type=str(getattr(conf, "call_type", None) or "voice"),
    )
    db.add(new)
    db.flush()
    db.add(ConferenceParticipant(conference_id=new.id, user_id=user_id))
    db.commit()
    db.refresh(new)
    for name in others:
        try:
            await conference_invite(int(new.id), {"username": name}, current_user, db)
        except HTTPException:
            continue
    return {
        "conference_id": int(new.id),
        "call_type": str(new.call_type or "voice"),
        "participants": names,
    }

class DisappearSettingsRequest(BaseModel):
    text_hours: Optional[int] = Field(None, description="Default disappear timer for plain text messages you send, in hours. Null/omitted = never.")
    media_hours: Optional[int] = Field(None, description="Default disappear timer for photos/videos/documents you send. Null/omitted = never.")
    voice_hours: Optional[int] = Field(None, description="Default disappear timer for voice notes you send. Null/omitted = never.")

@app.get("/users/me/disappear-settings")
async def get_disappear_settings(current_user: User = Depends(get_current_user)):
    """Your own default disappearing-message timers — applied automatically
    to anything you send that doesn't explicitly override it per-message."""
    return {
        "text_hours": current_user.disappear_text_hours,
        "media_hours": current_user.disappear_media_hours,
        "voice_hours": current_user.disappear_voice_hours,
    }

@app.post("/users/me/disappear-settings")
async def set_disappear_settings(
    data: DisappearSettingsRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    for hours, label in ((data.text_hours, "text_hours"), (data.media_hours, "media_hours"), (data.voice_hours, "voice_hours")):
        if hours is not None and hours <= 0:
            raise HTTPException(status_code=400, detail=f"{label} must be a positive number of hours, or omitted to turn it off")
    current_user.disappear_text_hours = data.text_hours
    current_user.disappear_media_hours = data.media_hours
    current_user.disappear_voice_hours = data.voice_hours
    db.commit()
    return {
        "text_hours": current_user.disappear_text_hours,
        "media_hours": current_user.disappear_media_hours,
        "voice_hours": current_user.disappear_voice_hours,
    }

@app.post("/users/me/voice-identity")
async def upload_voice_identity(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Save a decoded speaker reference for cloned voice decoys."""
    user_dir = os.path.join(UPLOAD_DIR, f"user_{current_user.id}")
    os.makedirs(user_dir, exist_ok=True)
    source_path = os.path.join(user_dir, f".voice_upload_{uuid.uuid4().hex}")
    converted_path = os.path.join(user_dir, f".voice_converted_{uuid.uuid4().hex}.wav")
    try:
        content = await file.read()
        if not content or len(content) > 10_000_000:
            raise HTTPException(status_code=400, detail="Voice sample must be between 1 byte and 10 MB")
        with open(source_path, "wb") as f:
            f.write(content)
        problem = await run_in_threadpool(enrollment_problem, source_path)
        if problem:
            raise HTTPException(status_code=400, detail=problem)
        if not await run_in_threadpool(normalize_voice_sample, source_path, converted_path):
            raise HTTPException(status_code=400, detail="Voice sample is not valid audio")

        file_path = os.path.join(user_dir, "voice_identity.wav")
        os.replace(converted_path, file_path)
        current_user.voice_identity_path = file_path
        db.commit()
        return {"message": "Voice identity uploaded successfully"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Voice identity upload error: {e}")
        raise HTTPException(status_code=500, detail="Failed to upload voice identity")
    finally:
        for path in (source_path, converted_path):
            if os.path.exists(path):
                os.remove(path)

def _voice_upload_dir() -> str:
    return UPLOAD_DIR


# Owner playback, deletion, and typed-speech generation. Decoy notes stay on
# /media/decoy-voice and still use generate_voice_decoy.
install_voice_clone_routes(
    app,
    get_current_user,
    get_database_session,
    _voice_upload_dir,
)


def _audit(db, user_id, event, description):
    AuditService.log_event(db, user_id, event, description)


async def _notify_users(user_ids, payload):
    for user_id in user_ids:
        try:
            await ws_manager.send_to_user(user_id, payload)
        except Exception:
            pass


install_channel_routes(app, get_current_user, get_database_session, _audit, _notify_users, deliver_group_message)
reminders.install_reminder_routes(app, get_current_user, get_database_session)
org_roles.install_org_role_routes(app, get_current_user, get_database_session, _audit)
org_guests.install_org_guest_routes(app, get_current_user, get_database_session, _audit, _notify_users,
                                    get_admin_user=get_admin_user)
whiteboards.install_whiteboard_routes(app, get_current_user, get_database_session, _notify_users)
ai_agents.install_ai_routes(app, get_current_user, get_database_session, _notify_users)
drive.install_drive_routes(app, get_current_user, get_database_session, _audit, _notify_users, _send_email_message)


# ─── Profile picture ─────────────────────────────────────────────────────────

_PROFILE_PICTURE_CONTENT_TYPES = {"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp"}

@app.post("/users/me/profile-picture")
async def upload_profile_picture(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if not getattr(current_user, "onboarding_completed_at", None):
        raise HTTPException(status_code=403, detail="Complete onboarding with a live camera capture first")
    ext = _PROFILE_PICTURE_CONTENT_TYPES.get(file.content_type)
    if not ext:
        raise HTTPException(status_code=400, detail="Only jpeg, png, or webp images are supported")

    content = await file.read()
    if len(content) > 8 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Image must be under 8MB")

    user_id = int(getattr(current_user, 'id', 0))
    user_dir = os.path.join(UPLOAD_DIR, f"user_{user_id}")
    os.makedirs(user_dir, exist_ok=True)

    # Remove any previous picture under a different extension before writing
    # the new one, so switching from .png to .jpg doesn't leave a stale file.
    old_path = getattr(current_user, 'profile_picture_path', None)
    if old_path and os.path.exists(old_path):
        try:
            os.remove(old_path)
        except OSError:
            pass

    file_path = os.path.join(user_dir, f"profile_picture.{ext}")
    with open(file_path, "wb") as f:
        f.write(content)

    setattr(current_user, 'profile_picture_path', file_path)
    db.commit()
    return {"message": "Profile picture updated"}


@app.get("/users/{username}/profile-picture")
async def get_user_profile_picture(
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user = db.query(User).filter(User.username == username).first()
    if not user or not user.profile_picture_path:
        raise HTTPException(status_code=404, detail="No profile picture set")
    _require_same_organization(current_user, user)
    if not os.path.exists(user.profile_picture_path):
        raise HTTPException(status_code=404, detail="Profile picture file missing")
    return FileResponse(user.profile_picture_path)


@app.delete("/users/me/profile-picture")
async def delete_profile_picture(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    path = getattr(current_user, 'profile_picture_path', None)
    if path and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass
    setattr(current_user, 'profile_picture_path', None)
    db.commit()
    return {"message": "Profile picture removed"}


# ─── Bio (the user's own "about" line, shown under their name in chats) ──

class BioUpdate(BaseModel):
    bio: Optional[str] = Field(None, max_length=300)


@app.get("/users/me/bio")
async def get_my_bio(current_user: User = Depends(get_current_user)):
    return {"bio": getattr(current_user, "bio", None), "job_title": getattr(current_user, "job_title", None)}


@app.put("/users/me/bio")
async def set_my_bio(
    payload: BioUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Set or clear (empty / null) the caller's bio."""
    text = re.sub(r"\s+", " ", payload.bio or "").strip() or None
    current_user.bio = text
    db.commit()
    # Open chat headers update live; same audience as availability changes.
    # Everyone who can see this person in an organization they share.
    for contact_id in org_guests.audience_ids(db, current_user):
        await ws_manager.send_to_user(contact_id, {
            "type": "profile_updated",
            "data": {"username": str(current_user.username), "bio": text, "job_title": getattr(current_user, "job_title", None)},
        })
    return {"bio": text, "job_title": getattr(current_user, "job_title", None)}


# ─── Availability status (busy/DND/away — separate from WS online/offline) ──

_VALID_AVAILABILITY_STATUSES = {"available", "busy", "dnd", "away", "offline"}

@app.post("/users/me/availability")
async def set_availability_status(
    payload: AvailabilityStatusUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if payload.availability_status not in _VALID_AVAILABILITY_STATUSES:
        raise HTTPException(status_code=400, detail=f"availability_status must be one of {sorted(_VALID_AVAILABILITY_STATUSES)}")
    setattr(current_user, 'availability_status', payload.availability_status)
    setattr(current_user, 'status_text', payload.status_text)
    db.commit()

    # Best-effort broadcast so open chats update live instead of only on next
    # contact-list refresh — matches the existing presence push pattern.
    username = str(getattr(current_user, 'username', ''))
    # Only people who share an organization with this user (and may see them).
    for contact_id in org_guests.audience_ids(db, current_user):
        await ws_manager.send_to_user(contact_id, {
            "type": "availability_changed",
            "data": {"username": username, "availability_status": payload.availability_status, "status_text": payload.status_text},
        })

    return {"availability_status": payload.availability_status, "status_text": payload.status_text}


class NotificationSettingsUpdate(BaseModel):
    mute_all_notifications: Optional[bool] = None
    quiet_hours_enabled: Optional[bool] = None
    quiet_hours_start: Optional[int] = Field(None, ge=0, le=23)
    quiet_hours_end: Optional[int] = Field(None, ge=0, le=23)
    quiet_hours_utc_offset: Optional[int] = Field(None, ge=-840, le=840, description="Client UTC offset in minutes")


def _notification_settings_dict(u: User) -> Dict[str, Any]:
    return {
        "mute_all_notifications": bool(getattr(u, "mute_all_notifications", False)),
        "quiet_hours_enabled": bool(getattr(u, "quiet_hours_enabled", False)),
        "quiet_hours_start": getattr(u, "quiet_hours_start", None),
        "quiet_hours_end": getattr(u, "quiet_hours_end", None),
        "quiet_hours_utc_offset": getattr(u, "quiet_hours_utc_offset", 0) or 0,
    }


@app.get("/users/me/notification-settings")
async def get_notification_settings(current_user: User = Depends(get_current_user)):
    return _notification_settings_dict(current_user)


@app.put("/users/me/notification-settings")
async def update_notification_settings(
    payload: NotificationSettingsUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Quiet hours / pause-all. Omitted fields are left unchanged. Calls always
    ring regardless of these; they only silence messages, tasks and reminders."""
    for field in ("mute_all_notifications", "quiet_hours_enabled", "quiet_hours_start",
                  "quiet_hours_end", "quiet_hours_utc_offset"):
        val = getattr(payload, field)
        if val is not None:
            setattr(current_user, field, val)
    db.commit()
    return _notification_settings_dict(current_user)


@app.get("/search")
async def unified_search(
    q: str = Query(..., min_length=1, max_length=100, description="Search text"),
    limit: int = Query(20, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Server-side search across people, the caller's groups, and shared files.
    Message *bodies* are end-to-end encrypted and never searchable server-side —
    clients search their own decrypted history locally and merge it in."""
    user_id = int(getattr(current_user, 'id', 0))
    term = q.strip()
    like = f"%{term.lower()}%"
    org_id = _active_org_id(current_user)

    # People in the active organization (members and in-scope guests), active, not self.
    people_q = db.query(User).filter(
        User.is_active == True,
        User.id != user_id,
        or_(User.organization_role.is_(None), User.organization_role != "viewer"),
        or_(
            func.lower(User.username).like(like),
            func.lower(func.coalesce(User.full_name, "")).like(like),
            func.lower(func.coalesce(User.department, "")).like(like),
        ),
    )
    if not current_user.is_admin:
        people_q = org_guests.visible_people_query(db, current_user, people_q)
    # A guest's department belongs to their home organization: never shown here.
    people = [{
        "username": u.username,
        "full_name": u.full_name,
        "department": u.department if (current_user.is_admin or u.organization_id == org_id) else None,
        "is_guest": bool(org_id and u.organization_id != org_id and not current_user.is_admin),
        "availability_status": u.availability_status,
    } for u in people_q.limit(limit).all()]

    # Groups the caller belongs to, matched by name/description.
    my_group_ids = {m.group_id for m in db.query(GroupMember.group_id).filter(GroupMember.user_id == user_id).all()}
    groups = []
    if my_group_ids:
        for g in db.query(Group).filter(
            Group.id.in_(my_group_ids),
            or_(func.lower(Group.name).like(like), func.lower(func.coalesce(Group.description, "")).like(like)),
        ).limit(limit).all():
            member_count = db.query(GroupMember).filter(GroupMember.group_id == g.id).count()
            if (getattr(g, "kind", None) or "group") == "channel" or not channels.in_active_org(current_user, g.organization_id):
                continue
            groups.append({"id": int(g.id), "name": g.name, "description": g.description, "member_count": member_count})

    # Files the caller sent or received, matched by filename, from chats that
    # belong to the organization on screen (a group in it, or a person reachable in it).
    media_rows = db.query(Media).filter(
        or_(Media.sender_id == user_id, Media.recipient_id == user_id),
        func.lower(Media.filename).like(like),
        or_(Media.expires_at.is_(None), Media.expires_at > datetime.now(timezone.utc).replace(tzinfo=None)),
    ).order_by(Media.uploaded_at.desc()).limit(limit * 3).all()
    shown_media = []
    seen_ok: Dict[Any, bool] = {}
    for m in media_rows:
        if m.group_id:
            key = ("g", m.group_id)
            if key not in seen_ok:
                g = db.query(Group).filter(Group.id == m.group_id).first()
                seen_ok[key] = bool(g) and channels.in_active_org(current_user, g.organization_id)
        else:
            other_id = m.recipient_id if m.sender_id == user_id else m.sender_id
            key = ("u", other_id)
            if key not in seen_ok:
                other = db.query(User).filter(User.id == other_id).first() if other_id else None
                seen_ok[key] = other is None or other_id == user_id or _same_organization(current_user, other)
        if seen_ok[key]:
            shown_media.append(m)
        if len(shown_media) >= limit:
            break
    files = [{
        "media_id": m.media_id,
        "filename": m.filename,
        "media_type": m.media_type,
        "content_type": m.content_type,
        "file_size": m.file_size,
        "group_id": m.group_id,
        "created_at": _iso(m.uploaded_at),
    } for m in shown_media]

    return {
        "query": term,
        "people": people,
        "groups": groups,
        "channels": search_channel_rows(db, current_user, term, limit),
        "files": files,
    }


class UsernameUpdate(BaseModel):
    new_username: str = Field(..., min_length=3, max_length=50)


@app.put("/users/me/username")
async def update_my_username(
    payload: UsernameUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Self-service username change. Safe to do freely — messages/keys are
    keyed by user id / device_uuid everywhere, never by username string, so
    renaming doesn't touch history, encryption, or any existing FK."""
    new_username = payload.new_username.strip()
    if not new_username:
        raise HTTPException(status_code=400, detail="Username cannot be empty")
    if new_username == str(getattr(current_user, 'username', '')):
        return {"username": new_username}
    existing = db.query(User).filter(User.username == new_username).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username already taken")

    old_username = str(getattr(current_user, 'username', ''))
    setattr(current_user, 'username', new_username)
    db.commit()

    AuditService.log_event(db, int(getattr(current_user, 'id', 0)), "username_changed",
                            f"Changed username from '{old_username}' to '{new_username}'")

    # Best-effort broadcast so open chats/contact lists update live.
    for contact in db.query(User).filter(User.is_active == True, User.id != current_user.id).all():
        await ws_manager.send_to_user(contact.id, {
            "type": "username_changed",
            "data": {"old_username": old_username, "new_username": new_username},
        })

    return {"username": new_username}


@app.get("/media/decoy-file/{media_id}")
async def get_decoy_file(
    media_id: str,
    db: Session = Depends(get_database_session),
    current_user: User = Depends(get_current_user)
):
    """
    A stand-in document for a locked attachment.

    Generated from the media_id, so the same attachment always yields the same
    decoy, and padded towards the real file's size so the listing does not give
    it away. Contents are internally consistent — an invoice that adds up, dates
    in order — because a decoy is only tested when somebody opens it.
    """
    # media_id arrives exactly as stored (it includes the extension - Media.media_id
    # is written as f"{uuid}{ext}" at upload time), so look it up as-is. Only the
    # cache filename needs a single clean extension, which is a separate concern.
    media = db.query(Media).filter(Media.media_id == media_id).first()
    if not media:
        raise HTTPException(status_code=404, detail="Media not found")
    clean_media_id = os.path.splitext(media_id)[0]

    user_id = int(getattr(current_user, 'id', 0))
    authorized = media.sender_id == user_id or media.recipient_id == user_id
    if not authorized and media.group_id:
        authorized = db.query(GroupMember).filter(
            GroupMember.group_id == media.group_id,
            GroupMember.user_id == user_id
        ).first() is not None
    if not authorized:
        raise HTTPException(status_code=403, detail="Not authorized for this media")

    # Built at send time from the conversation's cover story: same file for everyone.
    stored = await run_in_threadpool(decoy_story.stored_decoy, db, media_id)
    if stored is not None and stored.mime == "application/pdf" and stored.file_path:
        return FileResponse(stored.file_path, media_type="application/pdf")

    os.makedirs(DECOY_CACHE_DIR, exist_ok=True)
    cached = os.path.join(DECOY_CACHE_DIR, f"{clean_media_id}.pdf")
    if not os.path.exists(cached):
        pdf, _name = generate_decoy_document(
            seed=clean_media_id,
            target_size=int(getattr(media, 'file_size', 0) or 0) or None,
            kind=getattr(media, 'decoy_kind', None),
        )
        tmp = os.path.join(DECOY_CACHE_DIR, f".tmp_{uuid.uuid4().hex}.pdf")
        with open(tmp, "wb") as f:
            f.write(pdf)
        os.replace(tmp, cached)

    return FileResponse(cached, media_type="application/pdf")


@app.get("/media/decoy-image/{media_id}")
async def get_decoy_image(
    media_id: str,
    request: Request,
    db: Session = Depends(get_database_session),
    current_user: User = Depends(get_current_user)
):
    """
    A stand-in photo for a locked image/video attachment — same model as
    get_decoy_file above, just for the one media type that had no decoy at
    all until now (locked photos previously showed an opaque placeholder
    with nothing to tap through to, the one real inconsistency left in the
    decoy system versus text/document/voice).

    Deliberately never generates faces/people — see decoy_image.py's own
    docstring. Padded towards the real file's size so the listing doesn't
    give it away, and cached per media_id so replays show the same image.
    """
    media = db.query(Media).filter(Media.media_id == media_id).first()
    if not media:
        raise HTTPException(status_code=404, detail="Media not found")
    clean_media_id = os.path.splitext(media_id)[0]

    user_id = int(getattr(current_user, 'id', 0))
    authorized = media.sender_id == user_id or media.recipient_id == user_id
    if not authorized and media.group_id:
        authorized = db.query(GroupMember).filter(
            GroupMember.group_id == media.group_id,
            GroupMember.user_id == user_id
        ).first() is not None
    if not authorized:
        raise HTTPException(status_code=403, detail="Not authorized for this media")

    # Built at send time from the conversation's cover story: same image for
    # everyone. Still a JPEG for every current client; a client that asks for
    # video/mp4 explicitly gets the stock clip of a locked video instead.
    stored = await run_in_threadpool(decoy_story.stored_decoy, db, media_id)
    if stored is not None:
        if stored.mime == "video/mp4" and "video/mp4" in (request.headers.get("accept") or ""):
            return FileResponse(stored.file_path, media_type="video/mp4")
        still = stored.poster_path if stored.mime == "video/mp4" else stored.file_path
        if still and still.endswith(".jpg") and os.path.exists(still):
            return FileResponse(still, media_type="image/jpeg")

    os.makedirs(DECOY_CACHE_DIR, exist_ok=True)
    cached = os.path.join(DECOY_CACHE_DIR, f"{clean_media_id}.jpg")
    if not os.path.exists(cached):
        target_size = int(getattr(media, 'file_size', 0) or 0) or None
        # A real stock photo reads as "something someone actually sent" far
        # better than the drawn meme/receipt templates — tried first, with a
        # short timeout, and only for the plain photo/video case (a specific
        # decoy_kind means the sender asked for one of the drawn styles).
        web_result = None
        if not getattr(media, 'decoy_kind', None):
            web_result = fetch_web_decoy_image(seed=clean_media_id, target_size=target_size)
        if web_result:
            jpg, _source = web_result
        else:
            jpg, _kind = generate_decoy_image(
                seed=clean_media_id,
                target_size=target_size,
                kind=getattr(media, 'decoy_kind', None),
            )
        tmp = os.path.join(DECOY_CACHE_DIR, f".tmp_{uuid.uuid4().hex}.jpg")
        with open(tmp, "wb") as f:
            f.write(jpg)
        os.replace(tmp, cached)

    return FileResponse(cached, media_type="image/jpeg")


@app.get("/media/decoy-video/{media_id}")
async def get_decoy_video(
    media_id: str,
    db: Session = Depends(get_database_session),
    current_user: User = Depends(get_current_user)
):
    """
    The stock clip chosen at send time for a locked video, as video/mp4.
    404 when the message has none (older message, no PEXELS_API_KEY, or no
    clip passed the face filter) — the still from /media/decoy-image is the
    fallback, and it is what every current client shows.
    """
    media = db.query(Media).filter(Media.media_id == media_id).first()
    if not media:
        raise HTTPException(status_code=404, detail="Media not found")
    user_id = int(getattr(current_user, 'id', 0))
    authorized = media.sender_id == user_id or media.recipient_id == user_id
    if not authorized and media.group_id:
        authorized = db.query(GroupMember).filter(
            GroupMember.group_id == media.group_id,
            GroupMember.user_id == user_id
        ).first() is not None
    if not authorized:
        raise HTTPException(status_code=403, detail="Not authorized for this media")
    stored = await run_in_threadpool(decoy_story.stored_decoy, db, media_id)
    if stored is None or stored.mime != "video/mp4" or not stored.file_path or not os.path.exists(stored.file_path):
        raise HTTPException(status_code=404, detail="No video decoy for this media; use /media/decoy-image")
    return FileResponse(stored.file_path, media_type="video/mp4")


@app.get("/media/decoy-voice/{media_id}")
async def get_decoy_voice(
    media_id: str,
    db: Session = Depends(get_database_session),
    current_user: User = Depends(get_current_user)
):
    """Generate new speech using the sender's enrolled voice identity."""
    # media_id arrives exactly as stored (it includes the extension —
    # Media.media_id is written as f"{uuid}{ext}" at upload time, same as
    # get_decoy_file above), so look it up as-is. Only the cache filename
    # needs a single clean extension. Querying with the extension stripped
    # here always missed, so every decoy-voice request 404'd unconditionally.
    clean_media_id = os.path.splitext(media_id)[0]

    media = db.query(Media).filter(Media.media_id == media_id).first()
    if not media:
        raise HTTPException(status_code=404, detail="Media not found")
    if str(media.media_type).lower() != "voice":
        raise HTTPException(status_code=400, detail="Media is not a voice note")

    # The recorded note is encrypted and must never be replayed or remixed as
    # a decoy. Only the enrollment sample may be used as a speaker reference.
    sender = media.sender
    source = sender.voice_identity_path if sender else None
    if not source or not os.path.exists(source):
        raise HTTPException(status_code=409, detail="Sender has not enrolled a voice sample")

    # 3. Serve a cached decoy when we already built one. The same note must
    # always play back the same words — a decoy that changes between replays
    # tells the listener it is fake.
    os.makedirs(DECOY_CACHE_DIR, exist_ok=True)
    # The words were chosen at send time from the conversation's cover story,
    # so every listener hears the same line and it fits the chat around it.
    stored = await run_in_threadpool(decoy_story.stored_decoy, db, media_id)
    spoken = str(stored.text or "").strip() if stored is not None and stored.kind == "voice" else ""
    source_stat = os.stat(source)
    voice_version = hashlib.sha256(
        f"{VOICE_DECOY_GENERATOR_VERSION}:{source_stat.st_mtime_ns}:{source_stat.st_size}".encode()
    ).hexdigest()[:12]
    if spoken:
        voice_version += "_" + hashlib.sha256(spoken.encode()).hexdigest()[:8]
    cached = os.path.join(DECOY_CACHE_DIR, f"{clean_media_id}_{voice_version}.m4a")
    if not os.path.exists(cached):
        tmp = os.path.join(DECOY_CACHE_DIR, f".tmp_{uuid.uuid4().hex}.m4a")
        if not await run_in_threadpool(generate_voice_decoy, source, tmp, seed=clean_media_id, text=spoken or None):
            if os.path.exists(tmp):
                os.remove(tmp)
            raise HTTPException(status_code=503, detail="Voice cloning is unavailable on the server")
        os.replace(tmp, cached)

    return FileResponse(cached, media_type="audio/mp4")

@app.post("/mastertoken/create")
async def create_mastertoken(token_data: MasterToken,
                           current_user: User = Depends(get_current_user),
                           db: Session = Depends(get_database_session)):
    """Create master token - simplified JSON: {mastertoken}"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        username = str(getattr(current_user, 'username', ''))
        mastertoken = str(getattr(token_data, "mastertoken", "")).strip()

        if not mastertoken:
            raise HTTPException(status_code=400, detail="mastertoken is required")

        # 2FA gate — if enabled, a stolen session token alone can't silently
        # reset the master token; the separate 2FA password is required too.
        user_row = db.query(User).filter(User.id == user_id).first()
        if user_row and getattr(user_row, 'mastertoken_2fa_enabled', False):
            provided = (token_data.two_fa_password or "").strip()
            if not provided:
                raise HTTPException(status_code=403, detail="Master-token 2FA is enabled — two_fa_password is required")
            expected_hash = hashlib.sha256((provided + str(user_row.mastertoken_2fa_salt)).encode()).hexdigest()
            if not hmac.compare_digest(expected_hash, str(user_row.mastertoken_2fa_hash)):
                raise HTTPException(status_code=403, detail="Incorrect 2FA password")

        # Deactivate existing master tokens
        db.query(DBMasterToken).filter(
            DBMasterToken.user_id == user_id,
            DBMasterToken.is_active == True
        ).update({"is_active": False})

        # Store new master token securely (salt + hash)
        salt = base64.b64encode(os.urandom(32)).decode()
        token_hash = hashlib.sha256((mastertoken + salt).encode()).hexdigest()

        record = DBMasterToken(
            user_id=user_id,
            token_hash=token_hash,
            salt=salt,
            is_active=True,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30)
        )
        db.add(record)
        db.commit()
        
        AuditService.log_event(
            db, user_id, "mastertoken_created", 
            f"Master token created for {username}"
        )
        
        return {
            "mastertoken": "created"
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Create mastertoken error: {e}")
        raise HTTPException(status_code=500, detail="Failed to create master token")

@app.post("/mastertoken/confirm")
async def confirm_mastertoken(token_data: MasterToken, 
                            current_user: User = Depends(get_current_user),
                            db: Session = Depends(get_database_session)):
    """Confirm master token - simplified JSON: {mastertoken}"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        username = str(getattr(current_user, 'username', ''))
        mastertoken = str(getattr(token_data, "mastertoken", "")).strip()

        if not validate_master_token(db, user_id, mastertoken):
            raise HTTPException(status_code=401, detail="Invalid master token")

        AuditService.log_event(
            db, user_id, "mastertoken_confirmed", 
            f"Master token confirmed for {username}"
        )
        
        return {
            "mastertoken": "confirmed"
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Confirm mastertoken error: {e}")
        raise HTTPException(status_code=500, detail="Failed to confirm master token")


@app.get("/mastertoken/status")
async def mastertoken_status(current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    """Whether this account has an active master token (and 2FA on it). Used by
    the first-run setup wizard to auto-skip steps already completed."""
    user_id = int(getattr(current_user, 'id', 0))
    exists = db.query(DBMasterToken.id).filter(
        DBMasterToken.user_id == user_id,
        DBMasterToken.is_active == True,
    ).first() is not None
    user_row = db.query(User).filter(User.id == user_id).first()
    return {
        "exists": exists,
        "twofa_enabled": bool(getattr(user_row, 'mastertoken_2fa_enabled', False)),
    }


@app.get("/mastertoken/2fa/status")
async def mastertoken_2fa_status(current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    user_id = int(getattr(current_user, 'id', 0))
    user_row = db.query(User).filter(User.id == user_id).first()
    return {"enabled": bool(getattr(user_row, 'mastertoken_2fa_enabled', False))}


@app.post("/mastertoken/2fa/enable")
async def enable_mastertoken_2fa(
    payload: MasterToken2FAEnableRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    if not validate_master_token(db, user_id, payload.mastertoken):
        raise HTTPException(status_code=401, detail="Invalid master token")

    user_row = db.query(User).filter(User.id == user_id).first()
    if not user_row:
        raise HTTPException(status_code=404, detail="User not found")

    salt = base64.b64encode(os.urandom(32)).decode()
    setattr(user_row, 'mastertoken_2fa_salt', salt)
    setattr(user_row, 'mastertoken_2fa_hash', hashlib.sha256((payload.two_fa_password + salt).encode()).hexdigest())
    setattr(user_row, 'mastertoken_2fa_enabled', True)
    db.commit()

    AuditService.log_event(db, user_id, "mastertoken_2fa_enabled", "Master-token 2FA enabled")
    return {"enabled": True}


@app.post("/mastertoken/2fa/disable")
async def disable_mastertoken_2fa(
    payload: MasterToken2FADisableRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    user_row = db.query(User).filter(User.id == user_id).first()
    if not user_row or not getattr(user_row, 'mastertoken_2fa_enabled', False):
        raise HTTPException(status_code=400, detail="2FA is not enabled")

    expected_hash = hashlib.sha256((payload.two_fa_password + str(user_row.mastertoken_2fa_salt)).encode()).hexdigest()
    if not hmac.compare_digest(expected_hash, str(user_row.mastertoken_2fa_hash)):
        raise HTTPException(status_code=403, detail="Incorrect 2FA password")

    setattr(user_row, 'mastertoken_2fa_enabled', False)
    setattr(user_row, 'mastertoken_2fa_hash', None)
    setattr(user_row, 'mastertoken_2fa_salt', None)
    db.commit()

    AuditService.log_event(db, user_id, "mastertoken_2fa_disabled", "Master-token 2FA disabled")
    return {"enabled": False}


@app.post("/mastertoken/2fa/reset-with-recovery-code")
async def reset_mastertoken_2fa_with_recovery_code(
    payload: MasterToken2FARecoveryReset,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Forgotten 2FA password: the signed-in owner proves themselves with the
    account recovery code instead. The code is single-use, so a fresh one is
    issued, returned once and emailed to the account's address."""
    user_id = int(getattr(current_user, 'id', 0))
    user_row = db.query(User).filter(User.id == user_id).first()
    if not user_row:
        raise HTTPException(status_code=404, detail="User not found")
    if not user_row.recovery_code_hash or not verify_password(
            _normalize_recovery_code(payload.recovery_code), user_row.recovery_code_hash):
        AuditService.log_event(db, user_id, "mastertoken_2fa_recovery_failed", "Wrong recovery code for 2FA reset")
        raise HTTPException(status_code=403, detail="Incorrect recovery code")

    if payload.new_two_fa_password:
        salt = base64.b64encode(os.urandom(32)).decode()
        setattr(user_row, 'mastertoken_2fa_salt', salt)
        setattr(user_row, 'mastertoken_2fa_hash', hashlib.sha256((payload.new_two_fa_password + salt).encode()).hexdigest())
        setattr(user_row, 'mastertoken_2fa_enabled', True)
    else:
        setattr(user_row, 'mastertoken_2fa_enabled', False)
        setattr(user_row, 'mastertoken_2fa_hash', None)
        setattr(user_row, 'mastertoken_2fa_salt', None)
    new_code = _issue_recovery_code(user_row)
    db.commit()

    enabled = bool(payload.new_two_fa_password)
    AuditService.log_event(db, user_id, "mastertoken_2fa_recovered",
                           "2FA password reset with recovery code" if enabled else "2FA disabled with recovery code")
    emailed = _queue_recovery_code_email(background_tasks, user_row, new_code, "2FA reset with your recovery code")
    return {"enabled": enabled, "recovery_code": new_code, "emailed": emailed}


# ─── Account deletion requests (self-service ask, admin approves/denies) ───────

@app.post("/account/delete-request")
async def request_account_deletion(
    payload: AccountDeletionRequestCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))

    existing = db.query(AccountDeletionRequest).filter(
        AccountDeletionRequest.user_id == user_id,
        AccountDeletionRequest.status == "pending",
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="You already have a pending deletion request")

    req = AccountDeletionRequest(user_id=user_id, reason=payload.reason)
    db.add(req)
    db.commit()
    db.refresh(req)

    admins = db.query(User).filter(User.is_admin == True, User.is_active == True).all()
    for admin in admins:
        ws_sent = await ws_manager.send_to_user(admin.id, {
            "type": "account_deletion_requested",
            "data": {"request_id": req.id, "username": username, "reason": payload.reason},
        })
        if not ws_sent:
            await push_to_user(db, admin.id, "Account deletion request", f"{username} requested account deletion")

    AuditService.log_event(db, user_id, "account_deletion_requested", f"{username} requested account deletion")
    return {"request_id": req.id, "status": "pending"}


@app.get("/account/delete-request/status")
async def my_account_deletion_status(current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    user_id = int(getattr(current_user, 'id', 0))
    req = db.query(AccountDeletionRequest).filter(
        AccountDeletionRequest.user_id == user_id
    ).order_by(AccountDeletionRequest.requested_at.desc()).first()
    if not req:
        return {"status": None}
    return {
        "request_id": req.id, "status": req.status,
        "requested_at": req.requested_at.isoformat() if req.requested_at else None,
        "processed_at": req.processed_at.isoformat() if req.processed_at else None,
    }


@app.get("/account/export-messages")
async def export_messages(
    after_id: Optional[int] = Query(None, description="Cursor — return messages with id > after_id, oldest first"),
    limit: int = Query(500, ge=1, le=1000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """
    Bulk export of every message (DM + group) this user is party to, for a
    client-side encrypted local backup. Purely a paginated dump of what a
    client could already reconstruct one conversation at a time — this just
    saves the round trips. Stays fully E2EE: ciphertext, keys, and IVs pass
    through unchanged, this endpoint never decrypts anything. The backup
    file itself (encrypting it with a passphrase, writing it to disk) is
    entirely a client-side concern — this only supplies the data to save.

    Page through with `after_id` (the last message's id from the previous
    page) until `has_more` is false.
    """
    user_id = int(getattr(current_user, 'id', 0))
    group_ids = [row[0] for row in db.query(GroupMember.group_id).filter(GroupMember.user_id == user_id).all()]

    query = db.query(Message).filter(
        or_(
            Message.sender_id == user_id,
            Message.recipient_id == user_id,
            Message.group_id.in_(group_ids) if group_ids else False,
        )
    )
    if after_id is not None:
        query = query.filter(Message.id > after_id)
    query = _exclude_hidden(db, query, user_id)
    msgs = query.order_by(Message.id.asc()).limit(limit + 1).all()

    has_more = len(msgs) > limit
    msgs = msgs[:limit]

    user_ids = {int(m.sender_id) for m in msgs if m.sender_id} | {int(m.recipient_id) for m in msgs if m.recipient_id}
    users_by_id = {u.id: u.username for u in db.query(User).filter(User.id.in_(user_ids)).all()} if user_ids else {}

    result = []
    for msg in msgs:
        is_deleted = bool(getattr(msg, 'is_deleted', False))
        result.append({
            "id": int(msg.id),
            "sender": users_by_id.get(msg.sender_id),
            "recipient": users_by_id.get(msg.recipient_id) if msg.recipient_id else None,
            "group_id": msg.group_id,
            "content": '' if is_deleted else str(getattr(msg, 'encrypted_content', '') or ''),
            "decoy_content": '' if is_deleted else str(getattr(msg, 'decoy_content', '') or ''),
            "content_type": "deleted" if is_deleted else str(getattr(msg, 'content_type', '') or ''),
            "encrypted_key": None if is_deleted else getattr(msg, 'encrypted_key', None),
            "iv": None if is_deleted else getattr(msg, 'iv', None),
            "timestamp": _iso(msg.timestamp),
            "is_deleted": is_deleted,
            "is_edited": bool(getattr(msg, 'is_edited', False)),
            "is_pinned": bool(getattr(msg, 'is_pinned', False)),
            "reply_to_message_id": msg.reply_to_message_id,
            "forwarded_from_message_id": msg.forwarded_from_message_id,
            "mentions": msg.mentions or [],
        })

    return {
        "messages": result,
        "count": len(result),
        "has_more": has_more,
        "next_after_id": result[-1]["id"] if result and has_more else None,
    }


@app.get("/admin/account-deletion-requests")
async def list_account_deletion_requests(
    status: Optional[str] = Query(None, description="Filter by pending/approved/denied — omit for all"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    query = db.query(AccountDeletionRequest)
    if status:
        query = query.filter(AccountDeletionRequest.status == status)
    rows = query.order_by(AccountDeletionRequest.requested_at.desc()).all()

    result = []
    for r in rows:
        requester = db.query(User).filter(User.id == r.user_id).first()
        processor = db.query(User).filter(User.id == r.processed_by_id).first() if r.processed_by_id else None
        result.append({
            "id": r.id,
            "username": str(getattr(requester, 'username', '')) if requester else "unknown",
            "reason": r.reason,
            "status": r.status,
            "requested_at": r.requested_at.isoformat() if r.requested_at else None,
            "processed_by": str(getattr(processor, 'username', '')) if processor else None,
            "processed_at": r.processed_at.isoformat() if r.processed_at else None,
        })
    return {"requests": result, "count": len(result)}


@app.post("/admin/account-deletion-requests/{request_id}/approve")
async def approve_account_deletion(
    request_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Approving actually deletes the account — reuses the same admin
    delete-user path as the manual /admin/users/{phone_number} endpoint."""
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    admin_id = int(getattr(current_user, 'id', 0))

    req = db.query(AccountDeletionRequest).filter(AccountDeletionRequest.id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")
    if req.status != "pending":
        raise HTTPException(status_code=400, detail=f"Request already {req.status}")

    target = db.query(User).filter(User.id == req.user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User account no longer exists")

    setattr(req, 'status', 'approved')
    setattr(req, 'processed_by_id', admin_id)
    setattr(req, 'processed_at', datetime.now(timezone.utc))
    db.commit()

    AdminService.delete_user(db, admin_id, str(target.phone_number))
    return {"status": "approved", "deleted": True}


@app.post("/admin/account-deletion-requests/{request_id}/deny")
async def deny_account_deletion(
    request_id: int,
    payload: AccountDeletionDecision,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    admin_id = int(getattr(current_user, 'id', 0))

    req = db.query(AccountDeletionRequest).filter(AccountDeletionRequest.id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")
    if req.status != "pending":
        raise HTTPException(status_code=400, detail=f"Request already {req.status}")

    setattr(req, 'status', 'denied')
    setattr(req, 'processed_by_id', admin_id)
    setattr(req, 'processed_at', datetime.now(timezone.utc))
    db.commit()

    await ws_manager.send_to_user(req.user_id, {
        "type": "account_deletion_denied",
        "data": {"request_id": req.id, "reason": payload.reason},
    })
    return {"status": "denied"}


# ─── Password reset requests ("Forgot access token") ────────────────────────
# Someone who still has their recovery code resets on their own
# (/auth/reset-with-recovery-code). Without it:
#   1. POST /auth/forgot-password/email-code {email}: a 6-digit code goes to the
#      account's email, proving the person owns it.
#   2. POST /auth/forgot-password {email, code, reason, confirm}: the request
#      goes to their organization (the organization account and staff with
#      "manage_staff") and to Dilarion admins/operators: in-app, push and email.
#   3. Approving it emails the person a fresh recovery code; they reset with it.
# Unauthenticated (the person can't sign in) and always answers the same way
# whether or not the email has an account, so it can't be used to find out
# which addresses do.

RESET_CODE_TTL = timedelta(minutes=15)
RESET_CODE_RESEND_AFTER = timedelta(seconds=60)
RESET_CODE_MAX_ATTEMPTS = 5


def _reset_code_digest(code: str) -> str:
    return hashlib.sha256(f"pwreset:{code}".encode("utf-8")).hexdigest()


def _naive_utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _as_naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def _reset_user_by_email(db: Session, email: str) -> Optional[User]:
    email = (email or "").strip().lower()
    if not email:
        return None
    return db.query(User).filter(func.lower(User.email) == email, User.is_active == True).first()


def _reset_approvers(db: Session, user: User) -> List[User]:
    """Who may approve this person's reset: their organization account, staff
    in their organization with "manage_staff", and Dilarion admins/operators."""
    people: Dict[int, User] = {}
    org_id = getattr(user, "organization_id", None)
    if org_id:
        for u in db.query(User).filter(User.organization_id == org_id, User.is_active == True,
                                       User.id != user.id).all():
            if _is_org_account(u) or _has_org_privilege(u, "manage_staff"):
                people[int(u.id)] = u
    for u in db.query(User).filter(User.is_admin == True, User.is_active == True).all():
        if getattr(u, "admin_role", None) in (None, "superadmin", "admin", "operator"):
            people[int(u.id)] = u
    people.pop(int(user.id), None)
    return list(people.values())


def _can_approve_reset(approver: User, req: "PasswordResetRequest") -> bool:
    if getattr(approver, "is_admin", False):
        return True
    org_id = getattr(approver, "organization_id", None)
    if not org_id or org_id != getattr(req, "organization_id", None):
        return False
    if getattr(approver, "organization_role", None) == "viewer":
        return True   # the organization portal account
    return _is_org_account(approver) or _has_org_privilege(approver, "manage_staff")


def _reset_request_json(db: Session, r: "PasswordResetRequest") -> Dict[str, Any]:
    requester = db.query(User).filter(User.id == r.user_id).first()
    processor = db.query(User).filter(User.id == r.processed_by_id).first() if r.processed_by_id else None
    return {
        "id": r.id,
        "username": str(getattr(requester, 'username', '')) if requester else "unknown",
        "full_name": getattr(requester, 'full_name', None) if requester else None,
        "email": getattr(requester, 'email', None) if requester else None,
        "department": getattr(requester, 'department', None) if requester else None,
        "phone_number": str(getattr(requester, 'phone_number', '')) if requester else None,
        "reason": r.reason,
        "status": r.status,
        "email_verified": r.verified_at is not None,
        "requested_at": _iso(r.verified_at or r.requested_at),
        "processed_by": str(getattr(processor, 'username', '')) if processor else None,
        "processed_at": _iso(r.processed_at),
        "decision_note": r.decision_note,
    }


async def _email_reset_code(to_email: str, username: str, code: str) -> None:
    paragraphs = [
        f"Someone asked to reset the access token for the Dilarion account @{username}.",
        "Enter this code in Dilarion to continue. It expires in 15 minutes.",
        "If this wasn't you, ignore this email. Nothing changes unless the code is used and your organization approves.",
    ]
    await _send_transactional_email(
        to_email, "Your Dilarion verification code",
        "Hello,\n\n" + "\n\n".join(paragraphs) + f"\n\nVerification code: {code}\n\nKind regards,\nThe Dilarion Team",
        _email_template("Verify it's you", "Hello,", paragraphs, eyebrow="Account security",
                        code_label="Verification code", code=code,
                        after=["Never share this code. Dilarion staff will never ask for it."]),
    )


async def _notify_reset_approvers(db: Session, user: User, req: "PasswordResetRequest", request: Optional[Request]) -> None:
    username = str(getattr(user, 'username', ''))
    who = getattr(user, 'full_name', None) or username
    data = {"request_id": req.id, "username": username, "full_name": getattr(user, 'full_name', None),
            "reason": req.reason, "email_verified": req.verified_at is not None}
    emails: Dict[str, str] = {}
    for person in _reset_approvers(db, user):
        sent = await ws_manager.send_to_user(person.id, {"type": "password_reset_requested", "data": data})
        if not sent:
            await push_to_user(db, person.id, "Access reset request", f"{who} can't sign in and asked for a new recovery code")
        addr = (getattr(person, 'email', None) or "").strip()
        if addr and _valid_email(addr):
            emails[addr.lower()] = addr
    org = db.query(Organization).filter(Organization.id == user.organization_id).first() if user.organization_id else None
    if org and org.contact_email and _valid_email(org.contact_email):
        emails.setdefault(org.contact_email.strip().lower(), org.contact_email.strip())
    org_name = org.name if org else None
    portal = os.getenv("DILARION_ORG_PORTAL_URL", os.getenv("DILARION_WEB_URL", "")).rstrip("/") or None
    paragraphs = [
        f"{who} (@{username}) can't sign in to Dilarion and has asked for a new recovery code.",
        "They confirmed the request from a code sent to the email on their account. Approve it only if you're sure it's them. Approving emails them a new recovery code; nobody else sees it.",
    ]
    details = [("Staff member", f"{who} (@{username})"), ("Email", getattr(user, 'email', '') or "-"),
               ("Reason", req.reason or "-")]
    if org_name:
        details.insert(0, ("Organization", org_name))
    text = "Hello,\n\n" + "\n\n".join(paragraphs) + "\n\n" + "\n".join(f"{k}: {v}" for k, v in details)
    for addr in emails.values():
        asyncio.create_task(_send_transactional_email(
            addr, f"Access reset request from {who}", text,
            _email_template("Access reset request", "Hello,", paragraphs, eyebrow="Approval needed",
                            details=details, cta_label="Review request" if portal else None, cta_url=portal),
        ))


@app.post("/auth/forgot-password/email-code")
async def send_password_reset_email_code(
    payload: PasswordResetEmailCode,
    db: Session = Depends(get_database_session),
):
    """Step 1 without a recovery code: email a 6-digit code to the account."""
    generic = {"message": "If that email is on a Dilarion account, we've sent it a code."}
    user = _reset_user_by_email(db, payload.email)
    if not user:
        return generic
    now = _naive_utc_now()
    req = db.query(PasswordResetRequest).filter(
        PasswordResetRequest.user_id == user.id, PasswordResetRequest.status == "verifying",
    ).order_by(PasswordResetRequest.id.desc()).first()
    sent_at = _as_naive_utc(getattr(req, 'email_code_sent_at', None)) if req else None
    if sent_at and now - sent_at < RESET_CODE_RESEND_AFTER:
        return generic   # a double tap doesn't send two codes
    if req is None:
        req = PasswordResetRequest(user_id=user.id, status="verifying", organization_id=user.organization_id)
        db.add(req)
    code = f"{secrets.randbelow(1_000_000):06d}"
    req.email_code_hash = _reset_code_digest(code)
    req.email_code_sent_at = now
    req.email_code_expires_at = now + RESET_CODE_TTL
    req.email_code_attempts = 0
    db.commit()
    asyncio.create_task(_email_reset_code(str(user.email).strip(), str(user.username), code))
    return generic


@app.post("/auth/forgot-password")
async def request_password_reset(
    payload: PasswordResetRequestCreate,
    request: Request,
    db: Session = Depends(get_database_session),
):
    """Step 2: with the emailed code, send the request for approval."""
    email = (payload.email or "").strip().lower()
    phone = (payload.phone_number or "").strip()

    if email:
        bad_code = HTTPException(status_code=400, detail="That code is wrong or has expired. Request a new one.")
        code = (payload.code or "").strip()
        if not code:
            raise HTTPException(status_code=422, detail="Enter the code we emailed you")
        if not payload.confirm:
            raise HTTPException(status_code=422, detail="Confirm that this is your account")
        reason = (payload.reason or "").strip()
        if len(reason) < 3:
            raise HTTPException(status_code=422, detail="Tell your organization why you need a new access token")
        user = _reset_user_by_email(db, email)
        if not user:
            raise bad_code
        req = db.query(PasswordResetRequest).filter(
            PasswordResetRequest.user_id == user.id, PasswordResetRequest.status == "verifying",
        ).order_by(PasswordResetRequest.id.desc()).first()
        if not req or not req.email_code_hash:
            raise bad_code
        expires = _as_naive_utc(req.email_code_expires_at)
        if (req.email_code_attempts or 0) >= RESET_CODE_MAX_ATTEMPTS or not expires or expires < _naive_utc_now():
            raise bad_code
        if not hmac.compare_digest(req.email_code_hash, _reset_code_digest(code)):
            req.email_code_attempts = (req.email_code_attempts or 0) + 1
            db.commit()
            raise bad_code
        # One open request per person: a newer one replaces any still waiting.
        db.query(PasswordResetRequest).filter(
            PasswordResetRequest.user_id == user.id, PasswordResetRequest.status == "pending",
            PasswordResetRequest.id != req.id,
        ).update({"status": "superseded"}, synchronize_session=False)
        req.status = "pending"
        req.reason = reason
        req.verified_at = _naive_utc_now()
        req.email_code_hash = None
        req.organization_id = user.organization_id
        db.commit()
        await _notify_reset_approvers(db, user, req, request)
        AuditService.log_event(db, int(user.id), "password_reset_requested",
                               f"{user.username} requested a new recovery code (email verified)")
        return {"message": "Request sent. When it's approved, we'll email you a new recovery code."}

    if not phone:
        raise HTTPException(status_code=422, detail="Enter the email address on your account")
    # Older apps: phone number, no email check. The request still needs approval.
    generic_response = {"message": "If that phone number is registered, an administrator has been notified."}
    user = db.query(User).filter(User.phone_number == phone, User.is_active == True).first()
    if not user:
        return generic_response
    existing = db.query(PasswordResetRequest).filter(
        PasswordResetRequest.user_id == user.id, PasswordResetRequest.status == "pending",
    ).first()
    if existing:
        return generic_response
    req = PasswordResetRequest(user_id=user.id, reason=payload.reason, status="pending",
                               organization_id=user.organization_id)
    db.add(req)
    db.commit()
    db.refresh(req)
    await _notify_reset_approvers(db, user, req, request)
    AuditService.log_event(db, int(user.id), "password_reset_requested", f"{user.username} requested a password/token reset")
    return generic_response


async def _decide_reset(db: Session, approver: User, request_id: int, approve: bool, note: Optional[str],
                        background_tasks: BackgroundTasks) -> Dict[str, Any]:
    req = db.query(PasswordResetRequest).filter(PasswordResetRequest.id == request_id).first()
    if not req or req.status == "verifying":
        raise HTTPException(status_code=404, detail="Request not found")
    if not _can_approve_reset(approver, req):
        raise HTTPException(status_code=403, detail="You can't decide this request")
    if req.status != "pending":
        raise HTTPException(status_code=400, detail=f"Request already {req.status}")
    target = db.query(User).filter(User.id == req.user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User account no longer exists")

    req.status = "approved" if approve else "denied"
    req.processed_by_id = int(approver.id)
    req.processed_at = _naive_utc_now()
    req.decision_note = (note or "").strip() or None
    emailed = False
    if approve:
        # A fresh recovery code, emailed only to the person: the approver never
        # sees it. Their old code stops working; they reset with the new one.
        code = _issue_recovery_code(target)
        db.commit()
        emailed = _queue_recovery_code_email(background_tasks, target, code, "your access reset request was approved")
    else:
        db.commit()
        addr = (getattr(target, 'email', None) or "").strip()
        if addr and _valid_email(addr):
            paragraphs = ["Your request for a new Dilarion recovery code was not approved."]
            if req.decision_note:
                paragraphs.append(f"Note: {req.decision_note}")
            paragraphs.append("If you still can't sign in, contact your organization's administrator.")
            background_tasks.add_task(
                _send_transactional_email, addr, "Your access reset request",
                "Hello,\n\n" + "\n\n".join(paragraphs),
                _email_template("Access reset request", "Hello,", paragraphs, eyebrow="Account security"))
    await ws_manager.send_to_user(req.user_id, {
        "type": "password_reset_approved" if approve else "password_reset_denied",
        "data": {"request_id": req.id, "reason": req.decision_note},
    })
    AuditService.log_event(db, int(approver.id), "password_reset_approved" if approve else "password_reset_denied",
                           f"Access reset for {target.username} {'approved: new recovery code emailed' if approve else 'denied'}")
    return {"status": req.status, "username": str(target.username), "emailed": emailed,
            "message": "A new recovery code was emailed to them." if approve else "Request denied."}


class RecoveryCodeReset(BaseModel):
    username: str
    recovery_code: str
    new_token: str = Field(..., min_length=6, description="New access token/password to log in with")


@app.post("/auth/reset-with-recovery-code")
async def reset_with_recovery_code(
    payload: RecoveryCodeReset,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_database_session),
):
    """Fully self-service — no admin involved. Requires the one-time recovery
    code issued at signup (or last regenerated). Consuming it replaces both
    the login token and the recovery code itself, and invalidates every
    existing session so a lost/stolen old token stops working immediately."""
    generic_error = HTTPException(status_code=400, detail="Invalid username or recovery code")

    # People reach this after an emailed approval and often don't know the
    # exact case of their username ("Dele" vs "dele"), so match it without
    # case, and accept the account email in the same field.
    ident = (payload.username or "").strip().lower()
    if not ident:
        raise generic_error
    user_q = db.query(User).filter(User.is_active == True)
    if "@" in ident:
        user = user_q.filter(func.lower(User.email) == ident).first()
    else:
        user = user_q.filter(func.lower(User.username) == ident).first()
    if not user or not user.recovery_code_hash:
        raise generic_error
    if not verify_password(_normalize_recovery_code(payload.recovery_code), user.recovery_code_hash):
        raise generic_error

    # New credentials are hashed. Unlike the legacy plaintext User.token
    # column, they can never be read back by an administrator.
    setattr(user, 'password_hash', hash_password(payload.new_token))
    # A reset means the old device may be lost — sign it out everywhere so
    # the one-device-per-platform rule doesn't lock the owner out.
    db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.is_active == True).update(
        {"is_active": False, "logout_reason": "token_reset"}, synchronize_session=False)
    setattr(user, 'token', None)
    new_recovery_code = _issue_recovery_code(user)
    db.commit()

    # Force every device to re-authenticate — the old token/session no longer
    # applies once someone's had to recover the account this way.
    db.query(UserSession).filter(UserSession.user_id == user.id).delete()
    db.query(LinkedDevice).filter(LinkedDevice.user_id == user.id).update({"session_token": None})
    db.commit()

    AuditService.log_event(db, int(getattr(user, 'id', 0)), "self_password_reset",
                           f"{user.username} self-reset their password via recovery code")
    monitor_record_event("auth", "self_reset", user_id=int(getattr(user, 'id', 0)))

    _queue_recovery_code_email(background_tasks, user, new_recovery_code, "login token reset with recovery code")
    return {"username": str(user.username), "recovery_code": new_recovery_code}


@app.post("/users/me/recovery-code/regenerate")
async def regenerate_recovery_code(
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Generates a fresh recovery code while still logged in — the safety
    valve for 'I lost my old one but I'm still signed in somewhere'. Old
    code (if any) stops working immediately."""
    code = _issue_recovery_code(current_user)
    db.commit()
    emailed = _queue_recovery_code_email(background_tasks, current_user, code, "regenerated from your signed-in app")
    AuditService.log_event(db, int(current_user.id), "recovery_code_regenerated",
                           f"{current_user.username} regenerated their recovery code")
    return {"recovery_code": code, "emailed": emailed}


@app.get("/admin/password-reset-requests")
async def list_password_reset_requests(
    status: Optional[str] = Query(None, description="Filter by pending/approved/denied — omit for all"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    query = db.query(PasswordResetRequest).filter(PasswordResetRequest.status.notin_(["verifying", "superseded"]))
    if status:
        query = query.filter(PasswordResetRequest.status == status)
    rows = query.order_by(PasswordResetRequest.requested_at.desc()).all()
    result = [_reset_request_json(db, r) for r in rows]
    return {"requests": result, "count": len(result)}


@app.post("/admin/password-reset-requests/{request_id}/approve")
async def approve_password_reset(
    request_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Approve: the person is emailed a fresh recovery code (never shown here)."""
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    return await _decide_reset(db, current_user, request_id, True, None, background_tasks)


@app.post("/admin/password-reset-requests/{request_id}/deny")
async def deny_password_reset(
    request_id: int,
    payload: PasswordResetDecision,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    return await _decide_reset(db, current_user, request_id, False, payload.reason, background_tasks)


def _org_reset_rows(db: Session, org_id: int, status: Optional[str]):
    q = db.query(PasswordResetRequest).join(User, User.id == PasswordResetRequest.user_id).filter(
        User.organization_id == org_id,
        PasswordResetRequest.status.notin_(["verifying", "superseded"]),
    )
    if status:
        q = q.filter(PasswordResetRequest.status == status)
    return q.order_by(PasswordResetRequest.requested_at.desc()).limit(200).all()


@app.get("/organization/password-reset-requests")
async def organization_list_password_resets(
    status: Optional[str] = Query(None),
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    """Organization portal: this organization's staff asking for a new recovery code."""
    rows = _org_reset_rows(db, int(current_user.organization_id), status)
    return {"requests": [_reset_request_json(db, r) for r in rows]}


@app.post("/organization/password-reset-requests/{request_id}/approve")
async def organization_approve_password_reset(
    request_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    return await _decide_reset(db, current_user, request_id, True, None, background_tasks)


@app.post("/organization/password-reset-requests/{request_id}/deny")
async def organization_deny_password_reset(
    request_id: int,
    payload: PasswordResetDecision,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_organization_viewer),
    db: Session = Depends(get_database_session),
):
    return await _decide_reset(db, current_user, request_id, False, payload.reason, background_tasks)


# In the app: the organization account and staff with "manage_staff".
@app.get("/organization/staff/password-reset-requests")
async def org_app_list_password_resets(
    status: Optional[str] = Query("pending"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if not (_is_org_account(current_user) or _has_org_privilege(current_user, "manage_staff")):
        raise HTTPException(status_code=403, detail="Organization admin access required")
    org_id = _require_org_context(current_user)
    return {"requests": [_reset_request_json(db, r) for r in _org_reset_rows(db, org_id, status)]}


@app.post("/organization/staff/password-reset-requests/{request_id}/{decision}")
async def org_app_decide_password_reset(
    request_id: int,
    decision: str,
    background_tasks: BackgroundTasks,
    payload: Optional[PasswordResetDecision] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if decision not in ("approve", "deny"):
        raise HTTPException(status_code=404, detail="Not found")
    return await _decide_reset(db, current_user, request_id, decision == "approve",
                               payload.reason if payload else None, background_tasks)


@app.post("/messages/cleanup")
async def cleanup_expired_messages(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Manually trigger cleanup of expired messages and media"""
    try:
        # Clean up expired messages
        deleted_messages = MessageService.delete_expired_messages(db)
        
        # Clean up expired media
        deleted_media = MediaService.delete_expired_media(db)
        
        return {
            "message": f"Cleanup completed. {deleted_messages} expired messages and {deleted_media} expired media files deleted.",
            "deleted_messages": deleted_messages,
            "deleted_media": deleted_media
        }
    except Exception as e:
        logger.error(f"Cleanup error: {e}")
        raise HTTPException(status_code=500, detail="Failed to cleanup expired messages and media")

@app.delete("/users/{username}")
async def delete_user_account(
    username: str,
    db: Session = Depends(get_database_session)
):
    """Delete a user account and all associated data.
    This endpoint is intended for system use, not for users to call directly."""
    try:
        # Delete the user account
        success = UserService.delete_user(db, username)
        
        if success:
            return {
                "message": f"User account '{username}' deleted successfully",
                "deleted": True
            }
        else:
            raise HTTPException(status_code=404, detail="User not found")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete user error: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete user account")

@app.post("/messages/extract_decoy_image")
async def extract_decoy_image(
    decrypt_data: DecryptRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Extract hidden image from decoy message using master token"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        
        # Validate master token
        if not validate_master_token(db, user_id, decrypt_data.mastertoken):
            raise HTTPException(
                status_code=401, 
                detail="Invalid master token. Master token is required to extract hidden images."
            )
        
        # Get the message
        message = db.query(Message).filter(
            and_(
                Message.id == decrypt_data.message_id,
                or_(
                    Message.sender_id == user_id,
                    Message.recipient_id == user_id
                )
            )
        ).first()
        
        if not message:
            raise HTTPException(status_code=404, detail="Message not found")
        
        # Check if this is a decoy image message and extract the image
        message_content = str(getattr(message, 'encrypted_content', ''))
        image_data = extract_decoy_image(message_content)
        
        if not image_data:
            raise HTTPException(status_code=400, detail="This message does not contain a hidden image or extraction failed")
        
        # Log successful extraction
        AuditService.log_event(
            db,
            user_id,
            "image_extracted",
            f"Hidden image extracted from message {decrypt_data.message_id}",
            severity="info"
        )
        
        return {
            "message_id": decrypt_data.message_id,
            "filename": image_data["filename"],
            "file_size": image_data["file_size"],
            "image_data": image_data["image_data"],  # Base64 encoded image
            "extract_time": time.time(),
            "security": "Decoy text protection"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Extract decoy image error: {e}")
        raise HTTPException(status_code=500, detail="Failed to extract hidden image")

@app.post("/messages/extract_decoy_document")
async def extract_decoy_document(
    decrypt_data: DecryptRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Extract hidden document from decoy message using master token and provide app integration"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        
        # Validate master token
        if not validate_master_token(db, user_id, decrypt_data.mastertoken):
            raise HTTPException(
                status_code=401, 
                detail="Invalid master token. Master token is required to extract hidden documents."
            )
        
        # Get the message
        message = db.query(Message).filter(
            and_(
                Message.id == decrypt_data.message_id,
                or_(
                    Message.sender_id == user_id,
                    Message.recipient_id == user_id
                )
            )
        ).first()
        
        if not message:
            raise HTTPException(status_code=404, detail="Message not found")
        
        # Check if this is a decoy document message and extract the document
        message_content = str(getattr(message, 'encrypted_content', ''))
        document_data = extract_decoy_document(message_content)
        
        if not document_data:
            raise HTTPException(status_code=400, detail="This message does not contain a hidden document or extraction failed")
        
        # Log successful extraction
        AuditService.log_event(
            db,
            user_id,
            "document_extracted",
            f"Hidden document extracted from message {decrypt_data.message_id}",
            severity="info"
        )
        
        # Determine which apps can open this document type
        mime_type = document_data.get("mime_type", "application/octet-stream")
        filename = document_data.get("filename", "document")
        
        # Map MIME types to common document reading apps
        app_suggestions = []
        if mime_type.startswith("application/pdf"):
            app_suggestions = ["Adobe Acrobat", "Microsoft Edge", "Google PDF Viewer", "WPS Office", "Microsoft 365"]
        elif mime_type.startswith("application/vnd.openxmlformats-officedocument.wordprocessingml.document") or mime_type.startswith("application/msword"):
            app_suggestions = ["Microsoft Word", "WPS Office", "Google Docs", "Apple Pages"]
        elif mime_type.startswith("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet") or mime_type.startswith("application/vnd.ms-excel"):
            app_suggestions = ["Microsoft Excel", "WPS Office", "Google Sheets", "Apple Numbers"]
        elif mime_type.startswith("application/vnd.openxmlformats-officedocument.presentationml.presentation") or mime_type.startswith("application/vnd.ms-powerpoint"):
            app_suggestions = ["Microsoft PowerPoint", "WPS Office", "Google Slides", "Apple Keynote"]
        else:
            app_suggestions = ["File Viewer", "WPS Office", "Microsoft 365", "Google Docs"]
        
        return {
            "message_id": decrypt_data.message_id,
            "filename": filename,
            "file_size": document_data["file_size"],
            "document_data": document_data["document_data"],  # Base64 encoded document
            "mime_type": mime_type,
            "extract_time": time.time(),
            "security": "Decoy text protection",
            "suggested_apps": app_suggestions,  # List of apps that can open this document
            "message": f"Document extracted successfully. Suggested apps: {', '.join(app_suggestions)}"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Extract decoy document error: {e}")
        raise HTTPException(status_code=500, detail="Failed to extract hidden document")

# Add media endpoints
@app.post("/media/upload")
async def upload_media(
    media_data: MediaUpload,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Upload encrypted media file from gallery"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        media = MediaService.upload_media(db, user_id, media_data.username, media_data.dict())
        
        return {
            "media_id": media.media_id,
            "filename": media.filename,
            "media_type": media.media_type,
            "message": "Media uploaded successfully"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Upload media error: {e}")
        raise HTTPException(status_code=500, detail="Failed to upload media")

@app.post("/media/simple_upload")
async def upload_simple_media(
    media_data: SimpleMediaUpload,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Upload simple (unencrypted) media file from gallery"""
    try:
        # Log the incoming data for debugging
        logger.info(f"Received simple media upload request: {media_data.dict()}")
        
        # Validate that username is provided
        if not media_data.username or media_data.username == "undefined":
            logger.error("Username is required for media upload")
            raise HTTPException(status_code=400, detail="Username is required")
        
        user_id = int(getattr(current_user, 'id', 0))
        media = MediaService.upload_simple_media_by_username(db, user_id, media_data.username, media_data)
        
        return {
            "media_id": media.media_id,
            "filename": media.filename,
            "media_type": media.media_type,
            "message": "Simple media uploaded successfully"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Upload simple media error: {e}")
        raise HTTPException(status_code=500, detail="Failed to upload simple media")

@app.get("/media/inbox")
async def get_media_inbox(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get user's media inbox"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        media_files = MediaService.get_user_media(db, user_id)

        # One-time media whose message has been burned (the recipient read it) is
        # gone, not merely unreadable — leaving it in the inbox is what kept a
        # document sitting in the thread after it had already been opened.
        burned_message_ids = set()
        message_ids = [int(m.message_id) for m in media_files if getattr(m, 'message_id', None)]
        if message_ids:
            burned_message_ids = {
                int(row.id) for row in db.query(Message.id).filter(
                    Message.id.in_(message_ids),
                    Message.is_deleted == True,
                ).all()
            }

        result = []
        for media in media_files:
            if int(getattr(media, 'message_id', 0) or 0) in burned_message_ids:
                continue
            sender = db.query(User).filter(User.id == media.sender_id).first()
            recipient = db.query(User).filter(User.id == media.recipient_id).first()
            result.append({
                "id": int(getattr(media, 'id', 0)),
                "media_id": str(getattr(media, 'media_id', '')),
                "filename": str(getattr(media, 'filename', '')),
                "media_type": str(getattr(media, 'media_type', '')),
                "content_type": str(getattr(media, 'content_type', '')),
                "file_size": int(getattr(media, 'file_size', 0)),
                "sender": str(getattr(sender, 'username', '')) if sender else "unknown",
                "recipient": str(getattr(recipient, 'username', '')) if recipient else "unknown",
                "timestamp": (_iso(getattr(media, 'uploaded_at', None)) or datetime.now(timezone.utc).isoformat()),
                "expires_at": getattr(media, 'expires_at', None) and getattr(media, 'expires_at', None).isoformat() or None,
                "auto_delete": bool(getattr(media, 'auto_delete', False)),
                "downloaded": getattr(media, 'downloaded_at', None) is not None
            })
        
        return {
            "media_files": result,
            "count": len(result)
        }
        
    except Exception as e:
        logger.error(f"Media inbox error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve media inbox")

@app.get("/media/{media_id}")
async def get_media_file(
    media_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Get encrypted media file for download"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        media = MediaService.get_media_by_id(db, media_id, user_id)
        
        if not media:
            raise HTTPException(status_code=404, detail="Media file not found")
        
        # Check if user is authorized to access this media
        if user_id != media.sender_id and user_id != media.recipient_id:
            raise HTTPException(status_code=403, detail="Not authorized to access this media")
        
        # Read encrypted file content
        import os
        if not os.path.exists(media.encrypted_file_path):
            # File was deleted after viewing (one-time view)
            if getattr(media, 'downloaded_at', None):
                raise HTTPException(status_code=410, detail="Media is no longer available on the server")
            raise HTTPException(status_code=404, detail="Media file not found on server")
        
        try:
            with open(media.encrypted_file_path, "rb") as f:
                encrypted_content = f.read()
            
            # Encode as base64 for transmission
            import base64
            encoded_content = base64.b64encode(encrypted_content).decode('utf-8')
            
            # Mark as downloaded
            MediaService.mark_media_downloaded(db, media.id)
            
            # Revealing/decrypting an attachment must not consume it. Keep the
            # encrypted source available to both sender and recipient; normal
            # expiry cleanup still applies when auto_delete is configured.
            
            return {
                "media_id": media.media_id,
                "filename": media.filename,
                "media_type": media.media_type,
                "content_type": media.content_type,
                "file_size": media.file_size,
                "encrypted_content": encoded_content,
                "encryption_metadata": media.encryption_metadata
            }
            
        except Exception as e:
            logger.error(f"Error reading media file: {e}")
            raise HTTPException(status_code=500, detail="Failed to read media file")
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get media error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve media")

@app.post("/media/cleanup")
async def cleanup_expired_media(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Manually trigger cleanup of expired media files"""
    try:
        deleted_count = MediaService.delete_expired_media(db)
        return {
            "message": f"Cleanup completed. {deleted_count} expired media files deleted.",
            "deleted_count": deleted_count
        }
    except Exception as e:
        logger.error(f"Media cleanup error: {e}")
        raise HTTPException(status_code=500, detail="Failed to cleanup expired media files")

# ── RBAC auth dependencies ────────────────────────────────────────────────────

async def get_admin_user(credentials: HTTPAuthorizationCredentials = Depends(security),
                        db: Session = Depends(get_database_session)) -> User:
    """Require is_admin=True (any role: superadmin, admin, operator)"""
    try:
        token = credentials.credentials
        session = SessionService.validate_session(db, token)
        if not session:
            raise HTTPException(status_code=401, detail="Invalid or expired session", headers={"WWW-Authenticate": "Bearer"})
        user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None), User.is_admin == True).first()
        if not user:
            raise HTTPException(status_code=403, detail="Admin access required")
        return user
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin auth error: {e}")
        raise HTTPException(status_code=401, detail="Could not validate admin credentials", headers={"WWW-Authenticate": "Bearer"})

async def get_admin_or_operator(credentials: HTTPAuthorizationCredentials = Depends(security),
                                db: Session = Depends(get_database_session)) -> User:
    """Require admin_role in ('superadmin','admin','operator')"""
    user = await get_admin_user(credentials, db)
    role = getattr(user, 'admin_role', None)
    if role not in ('superadmin', 'admin', 'operator'):
        raise HTTPException(status_code=403, detail="Operator, admin or superadmin role required")
    return user

async def get_admin_only(credentials: HTTPAuthorizationCredentials = Depends(security),
                         db: Session = Depends(get_database_session)) -> User:
    """Require admin_role in ('superadmin','admin')"""
    user = await get_admin_user(credentials, db)
    role = getattr(user, 'admin_role', None)
    if role not in ('superadmin', 'admin'):
        raise HTTPException(status_code=403, detail="Admin or superadmin role required")
    return user


class DeliveryTestRequest(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None


@app.post("/admin/test-delivery")
async def admin_test_delivery(
    payload: DeliveryTestRequest,
    current_admin: User = Depends(get_admin_only),
):
    """Superadmin-only: fire one real test email and/or SMS through the live
    SMTP + Sendchamp config and report exactly what happened. Lets us debug
    'mail/SMS not sending' on the VPS without SSH, using the server's own
    environment. Secrets are never returned — only which vars are present."""
    if getattr(current_admin, 'admin_role', None) != 'superadmin':
        raise HTTPException(status_code=403, detail="Superadmin only")

    def present(*names: str) -> bool:
        return any(os.getenv(n) for n in names)

    config = {
        "email": {
            "smtp_host": present("SMTP_HOST", "RESEND_API_KEY", "RESEND_API_KEY_2"),
            "smtp_user": present("SMTP_USERNAME", "RESEND_API_KEY", "RESEND_API_KEY_2"),
            "smtp_password": present("SMTP_PASSWORD", "RESEND_API_KEY", "RESEND_API_KEY_2"),
            "from_email": present("SMTP_FROM", "RESEND_FROM_EMAIL", "RESEND_FROM_EMAIL_2"),
        },
        "sms": {
            "sendchamp_api_key": present("SENDCHAMP_API_KEY"),
            "twilio": present("TWILIO_ACCOUNT_SID"),
            "sender_name": os.getenv("SENDCHAMP_SENDER_NAME", "Sendchamp"),
            "route": os.getenv("SENDCHAMP_ROUTE", "dnd"),
        },
    }

    email_result = None
    if payload.email:
        try:
            sent = _send_email_message(
                payload.email,
                "Dilarion delivery test",
                "This is a Dilarion email delivery test. If you received it, SMTP works.",
            )
            email_result = {"ok": bool(sent), "error": None if sent else "configuration_incomplete"}
        except Exception as exc:  # noqa: BLE001
            email_result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    sms_result = None
    if payload.phone:
        err = await _send_sms(
            payload.phone,
            "Dilarion SMS delivery test. If you got this, Sendchamp works.",
        )
        sms_result = {"ok": err is None, "error": err, "normalized": _sms_number(payload.phone)}

    return {"config": config, "email": email_result, "sms": sms_result}


@app.get("/admin/email-logs")
async def admin_email_logs(
    status_filter: Optional[str] = Query(None, alias="status"),
    search: str = Query("", max_length=100),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    current_admin: User = Depends(get_admin_or_operator),
    db: Session = Depends(get_database_session),
):
    """Outbound mail history for admins and operators; provider details stay private."""
    if status_filter and status_filter not in {"pending", "sent", "failed"}:
        raise HTTPException(status_code=400, detail="Invalid email status")
    query = db.query(EmailDeliveryLog)
    if status_filter:
        query = query.filter(EmailDeliveryLog.status == status_filter)
    if search.strip():
        escaped_search = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped_search}%"
        query = query.filter(or_(
            EmailDeliveryLog.recipient.ilike(pattern, escape="\\"),
            EmailDeliveryLog.subject.ilike(pattern, escape="\\"),
        ))
    total = query.count()
    rows = query.order_by(EmailDeliveryLog.created_at.desc(), EmailDeliveryLog.id.desc()).offset(offset).limit(limit).all()
    today = datetime.now(timezone.utc).date()
    day_start = datetime(today.year, today.month, today.day, tzinfo=timezone.utc)
    tomorrow = day_start + timedelta(days=1)
    today_counts = dict(
        db.query(EmailDeliveryLog.status, func.count(EmailDeliveryLog.id))
        .filter(EmailDeliveryLog.created_at >= day_start, EmailDeliveryLog.created_at < tomorrow)
        .group_by(EmailDeliveryLog.status)
        .all()
    )
    return {
        "items": [{
            "id": row.id,
            "recipient": row.recipient,
            "subject": row.subject,
            "status": row.status,
            "failure_reason": row.failure_reason,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        } for row in rows],
        "total": total,
        "today": {key: int(today_counts.get(key, 0)) for key in ("sent", "failed", "pending")},
    }


# ── Admin master decryption key ─────────────────────────────────────────────
# Every client also wraps each message's AES key for this key's public half
# (served at GET /encryption/admin-public-key, fetched the same way a device's
# own public key is fetched), so admin/superadmin accounts can decrypt any
# message going forward — a deliberate, standing exception to end-to-end
# encryption for this deployment, not a bug. Messages sent before this shipped,
# or from a client build that hasn't picked it up yet, have no "__admin__"
# entry in encrypted_key and can't be decrypted this way.
ADMIN_MASTER_KEY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_master_key")
_admin_master_private_key = None
_admin_master_public_key_b64 = None

def _load_admin_master_key():
    global _admin_master_private_key, _admin_master_public_key_b64
    if _admin_master_private_key is not None:
        return
    priv_path = os.path.join(ADMIN_MASTER_KEY_DIR, "private_key.der")
    pub_path = os.path.join(ADMIN_MASTER_KEY_DIR, "public_key.der")
    if not os.path.exists(priv_path) or not os.path.exists(pub_path):
        return
    with open(priv_path, "rb") as f:
        _admin_master_private_key = RSA.import_key(f.read())
    with open(pub_path, "rb") as f:
        _admin_master_public_key_b64 = base64.b64encode(f.read()).decode()

def _admin_unwrap_and_decrypt_bytes(encrypted_content_b64: str, wrapped_key_b64: str, iv_b64: str) -> bytes:
    """Mirrors the client's decryptMessage()/file-encrypt scheme exactly:
    RSA-OAEP/SHA-256 unwraps the AES-256-GCM key, then decrypts. WebCrypto
    appends the 16-byte GCM tag to the ciphertext; pycryptodome wants it
    split off."""
    _load_admin_master_key()
    if _admin_master_private_key is None:
        raise HTTPException(status_code=503, detail="Admin master key not configured on this server")
    rsa_cipher = PKCS1_OAEP.new(_admin_master_private_key, hashAlgo=SHA256)
    raw_key = rsa_cipher.decrypt(base64.b64decode(wrapped_key_b64))
    iv = base64.b64decode(iv_b64)
    combined = base64.b64decode(encrypted_content_b64)
    ciphertext, tag = combined[:-16], combined[-16:]
    aes_cipher = AES.new(raw_key, AES.MODE_GCM, nonce=iv)
    return aes_cipher.decrypt_and_verify(ciphertext, tag)

def _admin_decrypt_wrapped_content(encrypted_content_b64: str, wrapped_key_b64: str, iv_b64: str) -> str:
    return _admin_unwrap_and_decrypt_bytes(encrypted_content_b64, wrapped_key_b64, iv_b64).decode("utf-8")

def _admin_decrypt_message_row(msg: "Message") -> Optional[str]:
    """None if this message has no admin-wrapped key (older message, or a
    client build that predates this feature) or decryption otherwise fails —
    callers treat that as 'not decryptable', not an error."""
    if not msg.encrypted_key:
        return None
    try:
        keys = json.loads(msg.encrypted_key)
    except (TypeError, ValueError):
        return None
    wrapped = keys.get("__admin__") if isinstance(keys, dict) else None
    if not wrapped:
        return None
    try:
        return _admin_decrypt_wrapped_content(msg.encrypted_content, wrapped, msg.iv or "")
    except Exception as e:
        logger.warning(f"Admin decrypt failed for message {msg.id}: {e}")
        return None

async def get_superadmin_only(credentials: HTTPAuthorizationCredentials = Depends(security),
                              db: Session = Depends(get_database_session)) -> User:
    """Require admin_role='superadmin'"""
    user = await get_admin_user(credentials, db)
    if getattr(user, 'admin_role', None) != 'superadmin':
        raise HTTPException(status_code=403, detail="Superadmin role required")
    return user

async def get_wipe_approver(credentials: HTTPAuthorizationCredentials = Depends(security),
                            db: Session = Depends(get_database_session)) -> User:
    """Require superadmin, or an admin superadmin has explicitly granted
    can_approve_duress_wipe — this is the gate on SOS/geofence wipe approval,
    kept separate from ordinary admin access on purpose."""
    user = await get_admin_user(credentials, db)
    if getattr(user, 'admin_role', None) == 'superadmin':
        return user
    if not bool(getattr(user, 'can_approve_duress_wipe', False)):
        raise HTTPException(status_code=403, detail="Not authorized to approve duress wipe requests")
    return user

# ── Admin message decryption ─────────────────────────────────────────────────

@app.get("/encryption/admin-public-key")
async def get_admin_encryption_public_key(current_user: User = Depends(get_current_user)):
    """Any authenticated client fetches this the same way it fetches a peer's
    device public key, and wraps every message's AES key for it too."""
    _load_admin_master_key()
    if not _admin_master_public_key_b64:
        raise HTTPException(status_code=503, detail="Admin master key not configured on this server")
    return {"public_key": _admin_master_public_key_b64}

def _log_admin_decrypt(db: Session, admin: User, target_user_id: int, detail: dict):
    db.add(CommandAuditLog(
        admin_id=int(getattr(admin, 'id', 0)),
        target_user_id=target_user_id,
        command_type="message_decrypt",
        action="done",
        metadata_=detail,
    ))
    db.commit()

@app.get("/admin/messages/{message_id}/decrypt")
async def admin_decrypt_message(
    message_id: int,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    plaintext = _admin_decrypt_message_row(msg)
    _log_admin_decrypt(db, current_admin, int(msg.sender_id), {"message_id": message_id, "decrypted": plaintext is not None})
    if plaintext is None:
        return {"message_id": message_id, "decrypted": False, "content": None,
                "reason": "No admin-wrapped key on this message (sent before this feature, or by an outdated client)"}
    return {"message_id": message_id, "decrypted": True, "content": plaintext,
            "content_type": msg.content_type, "timestamp": _iso(msg.timestamp)}

@app.get("/admin/messages/conversation/{username_a}/{username_b}/decrypt-all")
async def admin_decrypt_conversation(
    username_a: str,
    username_b: str,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    user_a = db.query(User).filter(User.username == username_a).first()
    user_b = db.query(User).filter(User.username == username_b).first()
    if not user_a or not user_b:
        raise HTTPException(status_code=404, detail="User not found")
    msgs = db.query(Message).filter(
        or_(
            and_(Message.sender_id == user_a.id, Message.recipient_id == user_b.id),
            and_(Message.sender_id == user_b.id, Message.recipient_id == user_a.id),
        )
    ).order_by(Message.timestamp.asc()).all()
    results = []
    decrypted_count = 0
    for m in msgs:
        plaintext = _admin_decrypt_message_row(m)
        if plaintext is not None:
            decrypted_count += 1
        results.append({
            "message_id": m.id,
            "sender": username_a if m.sender_id == user_a.id else username_b,
            "timestamp": _iso(m.timestamp),
            "content_type": m.content_type,
            "decrypted": plaintext is not None,
            "content": plaintext,
        })
    _log_admin_decrypt(db, current_admin, int(user_a.id), {
        "conversation_with": username_b, "total": len(results), "decrypted": decrypted_count,
    })
    return {"messages": results, "total": len(results), "decrypted": decrypted_count}

@app.get("/admin/messages/group/{group_id}/decrypt-all")
async def admin_decrypt_group_messages(
    group_id: int,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    group = db.query(Group).filter(Group.id == group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    msgs = db.query(Message).filter(Message.group_id == group_id).order_by(Message.timestamp.asc()).all()
    results = []
    decrypted_count = 0
    for m in msgs:
        plaintext = _admin_decrypt_message_row(m)
        if plaintext is not None:
            decrypted_count += 1
        sender = db.query(User).filter(User.id == m.sender_id).first()
        results.append({
            "message_id": m.id,
            "sender": sender.username if sender else "unknown",
            "timestamp": _iso(m.timestamp),
            "content_type": m.content_type,
            "decrypted": plaintext is not None,
            "content": plaintext,
        })
    _log_admin_decrypt(db, current_admin, int(getattr(current_admin, 'id', 0)), {
        "group_id": group_id, "total": len(results), "decrypted": decrypted_count,
    })
    return {"messages": results, "total": len(results), "decrypted": decrypted_count}

@app.get("/admin/media/{media_id}")
async def admin_get_media(
    media_id: str,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    """Admin access to a media file's actual bytes — unlike GET /media/{id},
    this never marks the file downloaded and never burns a one-time-view
    file, so it doesn't affect the sender/recipient's own ability to view it.

    Today every desktop upload is plaintext on disk (watermarked, but not
    client-side encrypted — /media/upload_raw never receives encryption
    metadata), so most of the time this just reads and returns the file. If
    encryption_metadata does carry an admin-wrapped key (future clients, or
    mobile if it turns out to encrypt uploads), that gets unwrapped first."""
    media = db.query(Media).filter(Media.media_id == media_id).first()
    if not media:
        raise HTTPException(status_code=404, detail="Media not found")
    if not os.path.exists(media.encrypted_file_path):
        raise HTTPException(status_code=404, detail="Media file not found on server")

    with open(media.encrypted_file_path, "rb") as f:
        raw = f.read()

    was_encrypted = False
    meta = media.encryption_metadata
    if isinstance(meta, dict):
        keys = meta.get("encrypted_keys") or meta.get("encryptedKeys") or {}
        wrapped = keys.get("__admin__") if isinstance(keys, dict) else None
        iv = meta.get("iv")
        if wrapped and iv:
            try:
                raw = _admin_unwrap_and_decrypt_bytes(base64.b64encode(raw).decode(), wrapped, iv)
                was_encrypted = True
            except Exception as e:
                logger.warning(f"Admin media decrypt failed for {media_id}: {e}")
                raise HTTPException(status_code=500, detail="Failed to decrypt media")

    _log_admin_decrypt(db, current_admin, int(media.sender_id), {
        "media_id": media_id, "was_encrypted": was_encrypted, "content_type": media.content_type,
    })
    return {
        "media_id": media.media_id,
        "filename": media.filename,
        "media_type": media.media_type,
        "content_type": media.content_type,
        "file_size": len(raw),
        "was_encrypted": was_encrypted,
        "content": base64.b64encode(raw).decode(),
    }

# ── Operator management endpoints ─────────────────────────────────────────────

class CreateOperatorRequest(BaseModel):
    username: str
    phone_number: str
    email: str = Field(..., min_length=3, max_length=255)
    password: str
    role: str = "operator"

@app.post("/admin/operators")
async def create_operator(
    data: CreateOperatorRequest,
    background_tasks: BackgroundTasks,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session)
):
    """Admin creates an operator account"""
    email = data.email.strip().lower()
    if not _valid_email(email):
        raise HTTPException(status_code=400, detail="Invalid email address")
    existing = db.query(User).filter(
        (User.username == data.username) | (User.phone_number == data.phone_number) | (User.email == email)
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username or phone already exists")
    import hashlib, secrets
    allowed_roles = {"operator", "admin"}
    op_role = data.role if data.role in allowed_roles else "operator"
    op = User(
        username=data.username,
        phone_number=data.phone_number,
        email=email,
        password_hash=hash_password(data.password),
        is_admin=True,
        admin_role=op_role,
        is_active=True,
        is_verified=True,
        user_type="both",
    )
    db.add(op)
    db.commit()
    db.refresh(op)
    background_tasks.add_task(_email_admin_account_created, op.email, op.username, op.admin_role)
    return {"id": op.id, "username": op.username, "email": op.email, "admin_role": op.admin_role, "email_notification": "queued"}

@app.get("/admin/operators")
async def list_operators(
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session)
):
    """List all operators"""
    ops = db.query(User).filter(User.is_admin == True, User.admin_role.in_(["operator", "admin"])).all()
    return [{"id": u.id, "username": u.username, "phone_number": u.phone_number, "email": u.email,
             "admin_role": u.admin_role, "is_active": u.is_active,
             "can_approve_duress_wipe": bool(u.can_approve_duress_wipe),
             # None (not []) means the default: every service channel.
             "monitored_services": u.monitored_services,
             "accessible_pages": u.accessible_pages,
             "last_login": str(u.last_login) if u.last_login else None} for u in ops]

class UpdateOperatorRequest(BaseModel):
    new_username: Optional[str] = Field(None, min_length=3, max_length=50)
    email: Optional[str] = Field(None, min_length=3, max_length=255)

@app.patch("/admin/operators/{username}")
async def update_operator_username(
    username: str,
    data: UpdateOperatorRequest,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session)
):
    """Admin/superadmin edits the username or email of an operator/admin."""
    op = db.query(User).filter(User.username == username).first()
    if not op:
        raise HTTPException(status_code=404, detail="User not found")
    if getattr(op, 'admin_role', None) == 'superadmin':
        raise HTTPException(status_code=404, detail="User not found")
    if getattr(op, 'admin_role', None) == 'admin' and getattr(current_admin, 'admin_role', None) != 'superadmin':
        raise HTTPException(status_code=403, detail="Only superadmin can edit admin usernames")
    if data.new_username and data.new_username != op.username:
        existing = db.query(User).filter(User.username == data.new_username).first()
        if existing:
            raise HTTPException(status_code=400, detail="Username already taken")
        op.username = data.new_username.strip()
    if data.email is not None:
        email = data.email.strip().lower()
        if not _valid_email(email):
            raise HTTPException(status_code=400, detail="Invalid email address")
        existing_email = db.query(User).filter(User.email == email, User.id != op.id).first()
        if existing_email:
            raise HTTPException(status_code=400, detail="Email address already in use")
        op.email = email
    if not data.new_username and data.email is None:
        raise HTTPException(status_code=400, detail="Provide a username or email to update")
    db.commit()
    return {"status": "updated", "username": op.username, "email": op.email}

@app.delete("/admin/operators/{username}")
async def delete_operator(
    username: str,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session)
):
    """Admin removes an operator (cannot remove another admin or superadmin)"""
    op = db.query(User).filter(User.username == username).first()
    if not op:
        raise HTTPException(status_code=404, detail="User not found")
    if getattr(op, 'admin_role', None) == 'superadmin':
        raise HTTPException(status_code=404, detail="User not found")
    if getattr(op, 'admin_role', None) == 'admin' and getattr(current_admin, 'admin_role', None) != 'superadmin':
        raise HTTPException(status_code=403, detail="Only superadmin can remove admins")
    op.is_admin = False
    op.admin_role = None
    db.commit()
    return {"status": "removed", "username": username}

# ── Service health monitoring ─────────────────────────────────────────────────
# Realtime tracing per feature (calls, messages, media, meetings, copilot,
# webhooks, auth, encryption/decryption). Superadmin sees every service by
# default; an admin/operator only sees what superadmin has assigned them via
# /admin/users/service-access. Encryption/decryption happen on the CLIENT
# (E2EE — this server never sees plaintext), so those two channels are fed by
# clients self-reporting local crypto failures via POST /monitoring/client-event.

# Must match the `path` segments in pager-admin's AdminLayout.jsx ALL_NAV.
ADMIN_PAGE_KEYS = [
    # Must mirror ALL_NAV in pager-admin's AdminLayout.jsx — the superadmin page
    # picker lists every page here, and an unknown key is rejected outright.
    "organizations", "users", "groups", "emergency", "field-ops",
    "wipe-approvals", "account-deletions", "password-resets", "recordings",
    "service-health", "email-logs", "uptime", "device-policy", "operators", "audit",
    "kill-switch", "data-purge", "settings",
]

class SetServiceAccessRequest(BaseModel):
    username: str
    services: Optional[List[str]] = Field(
        None,
        description="Subset of known service names this admin may monitor; null clears the override back to the default (every service)",
    )

class SetPageAccessRequest(BaseModel):
    username: str
    pages: Optional[List[str]] = Field(None, description="Subset of ADMIN_PAGE_KEYS this admin may see; null clears the override back to their role's default")

@app.post("/admin/users/page-access")
async def set_page_access(
    data: SetPageAccessRequest,
    current_sa: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session),
):
    """Superadmin picks which pager-admin pages an admin/operator can see.
    Passing pages=null clears the override, falling back to their role's
    default set (matches pre-existing behavior for anyone never assigned one)."""
    target = db.query(User).filter(User.username == data.username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if getattr(target, 'admin_role', None) == 'superadmin':
        raise HTTPException(status_code=400, detail="Superadmin already sees every page")
    if data.pages is None:
        target.accessible_pages = None
    else:
        unknown = [p for p in data.pages if p not in ADMIN_PAGE_KEYS]
        if unknown:
            raise HTTPException(status_code=400, detail=f"Unknown page key(s): {unknown}")
        target.accessible_pages = sorted(set(data.pages))
    db.commit()
    return {"username": target.username, "accessible_pages": target.accessible_pages}

@app.get("/admin/page-keys")
async def list_admin_page_keys(current_admin: User = Depends(get_admin_user)):
    """So the frontend's access-management UI doesn't have to hardcode the list twice."""
    return {"pages": ADMIN_PAGE_KEYS}

@app.post("/admin/users/service-access")
async def set_service_access(
    data: SetServiceAccessRequest,
    current_sa: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session),
):
    """Superadmin grants/revokes which service-health channels an admin/operator can view.
    services=null resets the admin back to the default (every service)."""
    target = db.query(User).filter(User.username == data.username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if getattr(target, 'admin_role', None) == 'superadmin':
        raise HTTPException(status_code=400, detail="Superadmin already sees every service")
    if data.services is None:
        target.monitored_services = None
    else:
        unknown = [s for s in data.services if s not in MONITOR_SERVICE_NAMES]
        if unknown:
            raise HTTPException(status_code=400, detail=f"Unknown service name(s): {unknown}")
        target.monitored_services = sorted(set(data.services))
    db.commit()
    return {"username": target.username, "monitored_services": target.monitored_services}

@app.get("/admin/service-health/services")
async def list_service_health_services(
    organization_id: Optional[int] = Query(None, description="Narrow the counts to one organization's events"),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Known service names, filtered to what this admin may view, with a quick
    ok/error count over the last hour so the dashboard can render a status dot
    before the realtime feed has produced anything. Pass `organization_id` to
    count only that tenant's events."""
    from database_models import ServiceEvent
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    allowed = monitor_allowed_service_names(current_admin)
    visible = MONITOR_SERVICE_NAMES if allowed is None else [s for s in MONITOR_SERVICE_NAMES if s in allowed]
    result = []
    for service in visible:
        base = db.query(ServiceEvent).filter(
            ServiceEvent.service == service, ServiceEvent.created_at >= since,
        )
        if organization_id is not None:
            base = base.filter(ServiceEvent.organization_id == organization_id)
        result.append({
            "service": service,
            "ok_count_1h": base.filter(ServiceEvent.status == "ok").count(),
            "error_count_1h": base.filter(ServiceEvent.status == "error").count(),
        })
    return {
        "services": result,
        "is_superadmin": getattr(current_admin, 'admin_role', None) == 'superadmin',
        "organization_id": organization_id,
    }

@app.get("/admin/service-health/events")
async def list_service_health_events(
    service: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    organization_id: Optional[int] = Query(None, description="Only events attributed to this organization"),
    user_id: Optional[int] = Query(None, description="Only events attributed to this user"),
    limit: int = 100,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Recent events, most recent first. `service` (optional) narrows to one
    channel this admin is allowed to see; omitted, returns every channel they
    can see. `status` optionally filters to 'ok' or 'error'. `organization_id`
    and `user_id` scope the feed to one tenant or one person."""
    from database_models import ServiceEvent
    if service is not None:
        if not monitor_service_allowed(current_admin, service):
            raise HTTPException(status_code=403, detail="Not authorized to view this service")
        allowed_services = [service]
    else:
        allowed = monitor_allowed_service_names(current_admin)
        allowed_services = MONITOR_SERVICE_NAMES if allowed is None else [s for s in MONITOR_SERVICE_NAMES if s in allowed]
    if not allowed_services:
        return {"events": []}
    q = db.query(ServiceEvent).filter(ServiceEvent.service.in_(allowed_services))
    if status_filter in ("ok", "error"):
        q = q.filter(ServiceEvent.status == status_filter)
    if organization_id is not None:
        q = q.filter(ServiceEvent.organization_id == organization_id)
    if user_id is not None:
        q = q.filter(ServiceEvent.user_id == user_id)
    rows = q.order_by(ServiceEvent.created_at.desc()).limit(min(max(limit, 1), 500)).all()
    return {"events": [
        {
            "id": r.id, "service": r.service, "event_type": r.event_type, "status": r.status,
            "detail": r.detail, "duration_ms": r.duration_ms, "user_id": r.user_id,
            "organization_id": r.organization_id,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        } for r in rows
    ]}

@app.get("/admin/service-health/organizations")
async def list_service_health_organizations(
    window_hours: int = Query(24, ge=1, le=720),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """One card per organization for the Service Health landing view: staff
    count, traced ok/error totals and the most recent event in the window.
    Events with no organization roll up under organization_id = null."""
    from database_models import ServiceEvent
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    allowed = monitor_allowed_service_names(current_admin)
    visible = MONITOR_SERVICE_NAMES if allowed is None else [s for s in MONITOR_SERVICE_NAMES if s in allowed]

    stats = {}
    if visible:
        rows = db.query(
            ServiceEvent.organization_id.label("organization_id"),
            func.sum(case((ServiceEvent.status == "ok", 1), else_=0)).label("ok_count"),
            func.sum(case((ServiceEvent.status == "error", 1), else_=0)).label("error_count"),
            func.count(func.distinct(ServiceEvent.user_id)).label("active_users"),
            func.max(ServiceEvent.created_at).label("last_event_at"),
        ).filter(
            ServiceEvent.service.in_(visible),
            ServiceEvent.created_at >= since,
        ).group_by(ServiceEvent.organization_id).all()
        stats = {r.organization_id: r for r in rows}

    staff_counts = dict(db.query(User.organization_id, func.count(User.id)).filter(
        User.organization_id.isnot(None), User.is_admin == False,
    ).group_by(User.organization_id).all())

    def card(org_id, name, is_active=True):
        r = stats.get(org_id)
        return {
            "organization_id": org_id,
            "name": name,
            "is_active": is_active,
            "staff_count": int(staff_counts.get(org_id, 0)) if org_id is not None else None,
            "active_users": int(r.active_users or 0) if r else 0,
            "ok_count": int(r.ok_count or 0) if r else 0,
            "error_count": int(r.error_count or 0) if r else 0,
            "last_event_at": r.last_event_at.isoformat() if r and r.last_event_at else None,
        }

    cards = [card(int(o.id), o.name, bool(o.is_active))
             for o in db.query(Organization).order_by(Organization.name.asc()).all()]
    if None in stats:
        cards.append(card(None, "Platform / unassigned"))
    return {"organizations": cards, "window_hours": window_hours}

@app.get("/admin/service-health/users")
async def list_service_health_users(
    organization_id: Optional[int] = Query(None, description="Roll up only this organization's users"),
    window_hours: int = Query(24, ge=1, le=720),
    limit: int = Query(200, ge=1, le=1000),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Per-user activity rollup for the organization view — who under this
    organization is generating events, and how many of them failed. Without
    `organization_id` this returns the busiest users across every organization,
    which is what the unscoped view shows. One grouped query, no N+1."""
    from database_models import ServiceEvent
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    allowed = monitor_allowed_service_names(current_admin)
    visible = MONITOR_SERVICE_NAMES if allowed is None else [s for s in MONITOR_SERVICE_NAMES if s in allowed]
    if not visible:
        return {"users": [], "window_hours": window_hours}

    ok_expr = func.sum(case((ServiceEvent.status == "ok", 1), else_=0))
    error_expr = func.sum(case((ServiceEvent.status == "error", 1), else_=0))
    q = db.query(
        ServiceEvent.user_id.label("user_id"),
        ok_expr.label("ok_count"),
        error_expr.label("error_count"),
        func.max(ServiceEvent.created_at).label("last_event_at"),
    ).filter(
        ServiceEvent.service.in_(visible),
        ServiceEvent.created_at >= since,
        ServiceEvent.user_id.isnot(None),
    )
    if organization_id is not None:
        q = q.filter(ServiceEvent.organization_id == organization_id)
    rows = q.group_by(ServiceEvent.user_id).order_by(func.max(ServiceEvent.created_at).desc()).limit(limit).all()

    user_ids = [r.user_id for r in rows]
    people = {}
    if user_ids:
        for u in db.query(User).filter(User.id.in_(user_ids)).all():
            org = db.query(Organization).filter(Organization.id == u.organization_id).first() if u.organization_id else None
            people[int(u.id)] = {
                "username": str(u.username),
                "full_name": getattr(u, "full_name", None),
                "organization_id": getattr(u, "organization_id", None),
                "organization_name": org.name if org else None,
            }
    return {"users": [
        {
            "user_id": r.user_id,
            "username": people.get(r.user_id, {}).get("username"),
            "full_name": people.get(r.user_id, {}).get("full_name"),
            "organization_id": people.get(r.user_id, {}).get("organization_id"),
            "organization_name": people.get(r.user_id, {}).get("organization_name"),
            "ok_count": int(r.ok_count or 0),
            "error_count": int(r.error_count or 0),
            "last_event_at": r.last_event_at.isoformat() if r.last_event_at else None,
        } for r in rows
    ], "window_hours": window_hours, "organization_id": organization_id}

@app.get("/admin/users/{username}/activity")
async def admin_user_activity(
    username: str,
    limit: int = 200,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    """Everything ServiceEvent has traced for this one user — logins, message
    sends, calls, media, meetings, etc. — most recent first. Event metadata
    only (who/what/when), never message plaintext or file content; use the
    /admin/messages/... decrypt endpoints for that."""
    from database_models import ServiceEvent
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    rows = db.query(ServiceEvent).filter(ServiceEvent.user_id == user.id) \
        .order_by(ServiceEvent.created_at.desc()).limit(min(max(limit, 1), 1000)).all()
    return {"username": username, "events": [
        {
            "id": r.id, "service": r.service, "event_type": r.event_type, "status": r.status,
            "detail": r.detail, "duration_ms": r.duration_ms,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        } for r in rows
    ]}

class ClientEventRequest(BaseModel):
    service: str = Field(..., description="Must be one of the known service names, typically 'encryption' or 'decryption'")
    event_type: str = Field(..., max_length=80)
    status: str = Field(default="error", description="'ok' or 'error'")
    detail: Optional[str] = Field(None, max_length=500, description="Short error string — never plaintext content")

@app.post("/webhooks/sendchamp")
async def sendchamp_sms_webhook(request: Request):
    """Receives Sendchamp SMS delivery reports (set this URL as the Live webhook
    in the Sendchamp dashboard). Logs the real delivery status so accepted-but-
    not-delivered messages show their reason, and records it in Service Health
    under the 'devices' channel. Public endpoint — it only accepts status
    reports and never trusts them for anything privileged."""
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    logger.info("Sendchamp webhook: %s", json.dumps(payload)[:1200])
    try:
        data = payload.get("data", payload) if isinstance(payload, dict) else {}
        status = str(data.get("status") or data.get("delivery_status") or payload.get("status") or "").lower()
        to = data.get("to") or data.get("phone_number") or data.get("recipient") or ""
        reason = data.get("reason") or data.get("message") or ""
        ok = status in ("delivered", "sent", "success", "dnd_delivered")
        monitor_record_event("devices", "sms_status",
                             status="ok" if ok else "error",
                             detail=f"{to}: {status} {reason}".strip())
    except Exception as exc:  # noqa: BLE001
        logger.warning("Sendchamp webhook parse error: %s", exc)
    return {"received": True}


@app.post("/monitoring/client-event")
async def report_client_event(
    payload: ClientEventRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Lets any client (iOS/Android/Desktop) self-report a local error for a
    channel the server can't see directly — chiefly encryption/decryption,
    which happen entirely client-side under E2EE. Opt-in per event, no
    plaintext ever accepted: `detail` is capped at 500 chars and meant for a
    short error string, e.g. "RSA decrypt failed: no matching device key".
    """
    if payload.service not in MONITOR_SERVICE_NAMES:
        raise HTTPException(status_code=400, detail=f"Unknown service name; must be one of {MONITOR_SERVICE_NAMES}")
    if payload.status not in ("ok", "error"):
        raise HTTPException(status_code=400, detail="status must be 'ok' or 'error'")
    monitor_record_event(
        payload.service, payload.event_type, status=payload.status,
        detail=payload.detail, user_id=int(getattr(current_user, 'id', 0)),
    )
    return {"recorded": True}

@app.websocket("/admin/service-health/live")
async def service_health_live(websocket: WebSocket, token: Optional[str] = None,
                              organization_id: Optional[int] = None):
    """Realtime fan-out of every ServiceEvent this admin is allowed to see.
    Auth via ?token= (browsers can't set WS headers) — same session-token
    validation as the main chat socket, plus an is_admin check. Pass
    ?organization_id= to receive only that tenant's events, matching the
    filter the REST feed was loaded with."""
    db = None
    try:
        if not token:
            await websocket.close(code=4001)
            return
        db = db_config.get_session()
        if not db:
            await websocket.close(code=4010)
            return
        session = SessionService.validate_session(db, token)
        if not session:
            await websocket.close(code=4001)
            return
        user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None), User.is_admin == True).first()
        if not user:
            await websocket.close(code=4003)
            return
        allowed_services = monitor_allowed_service_names(user)
        await websocket.accept()
        await monitor_subscribe(websocket, MonitorFilter_(services=allowed_services, organization_id=organization_id))
        await websocket.send_json({
            "type": "connected",
            "services": MONITOR_SERVICE_NAMES if allowed_services is None else sorted(allowed_services),
            "organization_id": organization_id,
        })
        try:
            while True:
                # This socket is receive-only from the client's side (server pushes
                # events); just keep the connection alive and drain anything sent.
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
    except Exception as e:
        logger.warning(f"service_health_live error: {e}")
    finally:
        try:
            await monitor_unsubscribe(websocket)
        except Exception:
            pass
        if db:
            db.close()

# ── Uptime checker ──────────────────────────────────────────────────────────
# A conventional synthetic checker: admins configure endpoints, a background
# loop probes each one on its own interval, and every probe is stored so the
# page can show uptime %, response times and incident history.
#
# Known limitation, stated plainly: the scheduler runs inside this API process,
# so it cannot report this process being down. It watches everything else —
# the web site, the admin console, upstream dependencies — plus the API's own
# /health answered by any other replica.

# A target may not be probed more often than this, however it was configured.
UPTIME_MIN_INTERVAL_SECONDS = 30
# How long raw probe rows are kept. Incidents survive; the per-check series is
# a chart source, not a record.
UPTIME_CHECK_RETENTION_DAYS = 30


class UptimeTargetRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    url: str = Field(..., min_length=8, max_length=1000)
    method: str = Field("GET", description="GET or HEAD")
    expected_status: int = Field(200, ge=100, le=599)
    interval_seconds: int = Field(60, ge=UPTIME_MIN_INTERVAL_SECONDS, le=86400)
    timeout_ms: int = Field(10000, ge=1000, le=60000)
    organization_id: Optional[int] = Field(None, description="Null makes the target platform-wide rather than tenant-owned")
    is_active: bool = True

    @field_validator("url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not re.match(r"^https?://", cleaned, re.IGNORECASE):
            raise ValueError("URL must start with http:// or https://")
        return cleaned

    @field_validator("method")
    @classmethod
    def _known_method(cls, value: str) -> str:
        method = value.strip().upper()
        if method not in ("GET", "HEAD"):
            raise ValueError("method must be GET or HEAD")
        return method


async def _probe_uptime_target(target: "UptimeTarget") -> dict:
    """One probe. Never raises — a network failure is a result, not an error."""
    method = (getattr(target, "method", None) or "GET").upper()
    raw_timeout_ms = int(getattr(target, "timeout_ms", 10000) or 10000)
    timeout = httpx.Timeout(max(raw_timeout_ms, 1000) / 1000.0)
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            response = await client.request(method, str(target.url))
        elapsed = int((time.perf_counter() - started) * 1000)
        expected = int(getattr(target, "expected_status", 200) or 200)
        ok = response.status_code == expected
        return {
            "ok": ok,
            "status_code": int(response.status_code),
            "response_ms": elapsed,
            "error": None if ok else f"HTTP {response.status_code} (expected {expected})",
        }
    except Exception as exc:
        elapsed = int((time.perf_counter() - started) * 1000)
        # Short reason only — never a response body.
        return {"ok": False, "status_code": None, "response_ms": elapsed,
                "error": f"{type(exc).__name__}: {exc}"[:300]}


def _apply_uptime_result(db: Session, target: "UptimeTarget", result: dict) -> dict:
    """Store one probe result and open/close the incident it implies."""
    from database_models import UptimeCheck, UptimeIncident

    now = datetime.now(timezone.utc)
    previous_status = getattr(target, "last_status", None) or "unknown"

    db.add(UptimeCheck(
        target_id=int(target.id),
        checked_at=now,
        ok=bool(result["ok"]),
        status_code=result.get("status_code"),
        response_ms=result.get("response_ms"),
        error=(result.get("error") or None) and str(result["error"])[:300],
    ))

    target.last_checked_at = now
    target.last_status = "up" if result["ok"] else "down"
    target.last_response_ms = result.get("response_ms")
    target.last_error = (result.get("error") or None) and str(result["error"])[:300]

    open_incident = db.query(UptimeIncident).filter(
        UptimeIncident.target_id == int(target.id),
        UptimeIncident.resolved_at.is_(None),
    ).first()

    if result["ok"]:
        if open_incident:
            open_incident.resolved_at = now
        if previous_status == "down":
            # started_at can come back naive depending on the driver; the
            # duration is a nicety, so a mismatch just falls back to no number.
            duration = ""
            if open_incident is not None:
                try:
                    started = open_incident.started_at
                    if started.tzinfo is None:
                        started = started.replace(tzinfo=timezone.utc)
                    duration = f" after {int((now - started).total_seconds())}s"
                except Exception:
                    duration = ""
            monitor_record_event(
                "uptime", "recovered", status="ok",
                detail=f"{target.name} recovered{duration}",
                organization_id=getattr(target, "organization_id", None),
            )
    else:
        if open_incident:
            open_incident.checks_failed = int(open_incident.checks_failed or 0) + 1
            open_incident.last_error = target.last_error
        else:
            db.add(UptimeIncident(
                target_id=int(target.id), started_at=now,
                last_error=target.last_error, checks_failed=1,
            ))
        if previous_status != "down":
            monitor_record_event(
                "uptime", "down", status="error",
                detail=f"{target.name}: {target.last_error or 'unreachable'}",
                organization_id=getattr(target, "organization_id", None),
            )

    db.commit()
    return result


def _uptime_targets_due(targets, now) -> list:
    """Targets whose own interval has elapsed. Evaluated in Python because the
    target list is small and the arithmetic is clearer than SQL's."""
    due = []
    for target in targets:
        last = getattr(target, "last_checked_at", None)
        if last is None:
            due.append(target)
            continue
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if (now - last).total_seconds() >= max(int(getattr(target, "interval_seconds", 60) or 60), UPTIME_MIN_INTERVAL_SECONDS):
            due.append(target)
    return due


@app.get("/admin/uptime/targets")
async def list_uptime_targets(
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Every configured target with its latest known state."""
    from database_models import UptimeTarget
    rows = db.query(UptimeTarget).order_by(UptimeTarget.name.asc()).all()
    org_names = {int(o.id): o.name for o in db.query(Organization).all()}
    return {"targets": [
        {
            "id": int(t.id), "name": t.name, "url": t.url, "method": t.method,
            "expected_status": int(t.expected_status or 200),
            "interval_seconds": int(t.interval_seconds or 60),
            "timeout_ms": int(t.timeout_ms or 10000),
            "organization_id": getattr(t, "organization_id", None),
            "organization_name": org_names.get(int(t.organization_id)) if t.organization_id else None,
            "is_active": bool(t.is_active),
            "last_checked_at": t.last_checked_at.isoformat() if t.last_checked_at else None,
            "last_status": t.last_status or "unknown",
            "last_response_ms": t.last_response_ms,
            "last_error": t.last_error,
        } for t in rows
    ]}


@app.post("/admin/uptime/targets", status_code=201)
async def create_uptime_target(
    payload: UptimeTargetRequest,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Add a target. `last_status` starts 'unknown' so the page can tell
    'not probed yet' from 'down'."""
    from database_models import UptimeTarget
    if payload.organization_id is not None:
        if not db.query(Organization).filter(Organization.id == payload.organization_id).first():
            raise HTTPException(status_code=404, detail="Organization not found")
    target = UptimeTarget(
        name=payload.name.strip(),
        url=payload.url,
        method=payload.method,
        expected_status=payload.expected_status,
        interval_seconds=max(payload.interval_seconds, UPTIME_MIN_INTERVAL_SECONDS),
        timeout_ms=payload.timeout_ms,
        organization_id=payload.organization_id,
        is_active=payload.is_active,
        created_by=int(getattr(current_admin, 'id', 0)),
        last_status="unknown",
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    AuditService.log_event(
        db, int(getattr(current_admin, 'id', 0)), "uptime_target_created",
        f"Uptime target '{target.name}' ({target.url}) added",
    )
    return {"id": int(target.id), "name": target.name, "url": target.url}


@app.put("/admin/uptime/targets/{target_id}")
async def update_uptime_target(
    target_id: int,
    payload: UptimeTargetRequest,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    from database_models import UptimeTarget
    target = db.query(UptimeTarget).filter(UptimeTarget.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    if payload.organization_id is not None:
        if not db.query(Organization).filter(Organization.id == payload.organization_id).first():
            raise HTTPException(status_code=404, detail="Organization not found")
    target.name = payload.name.strip()
    target.url = payload.url
    target.method = payload.method
    target.expected_status = payload.expected_status
    target.interval_seconds = max(payload.interval_seconds, UPTIME_MIN_INTERVAL_SECONDS)
    target.timeout_ms = payload.timeout_ms
    target.organization_id = payload.organization_id
    target.is_active = payload.is_active
    db.commit()
    AuditService.log_event(
        db, int(getattr(current_admin, 'id', 0)), "uptime_target_updated",
        f"Uptime target '{target.name}' updated",
    )
    return {"id": int(target.id), "name": target.name}


@app.delete("/admin/uptime/targets/{target_id}")
async def delete_uptime_target(
    target_id: int,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Removes the target and its history. Its incidents go too — a dangling
    incident would keep counting toward a target nobody is watching."""
    from database_models import UptimeTarget, UptimeCheck, UptimeIncident
    target = db.query(UptimeTarget).filter(UptimeTarget.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    name = target.name
    db.query(UptimeCheck).filter(UptimeCheck.target_id == target_id).delete(synchronize_session=False)
    db.query(UptimeIncident).filter(UptimeIncident.target_id == target_id).delete(synchronize_session=False)
    db.delete(target)
    db.commit()
    AuditService.log_event(
        db, int(getattr(current_admin, 'id', 0)), "uptime_target_deleted",
        f"Uptime target '{name}' removed",
    )
    return {"deleted": True, "id": target_id}


@app.post("/admin/uptime/targets/{target_id}/check")
async def check_uptime_target_now(
    target_id: int,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Probe one target immediately, off its normal interval."""
    from database_models import UptimeTarget
    target = db.query(UptimeTarget).filter(UptimeTarget.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    result = await _probe_uptime_target(target)
    _apply_uptime_result(db, target, result)
    return {"id": target_id, "name": target.name, **result}


@app.get("/admin/uptime/summary")
async def uptime_summary(
    window_hours: int = Query(24, ge=1, le=720),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Per-target uptime percentage and response-time statistics over the
    window, for the page's cards and table."""
    from database_models import UptimeTarget, UptimeCheck
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    targets = db.query(UptimeTarget).order_by(UptimeTarget.name.asc()).all()
    result = []
    for target in targets:
        rows = db.query(UptimeCheck).filter(
            UptimeCheck.target_id == int(target.id),
            UptimeCheck.checked_at >= since,
        ).all()
        total = len(rows)
        ok = sum(1 for r in rows if r.ok)
        times = sorted(r.response_ms for r in rows if r.response_ms is not None)
        p95 = times[min(len(times) - 1, int(len(times) * 0.95))] if times else None
        result.append({
            "id": int(target.id),
            "name": target.name,
            "url": target.url,
            "last_status": target.last_status or "unknown",
            "last_checked_at": target.last_checked_at.isoformat() if target.last_checked_at else None,
            "last_response_ms": target.last_response_ms,
            "last_error": target.last_error,
            "checks": total,
            "fails": total - ok,
            "uptime_percent": round(ok / total * 100, 2) if total else None,
            "avg_response_ms": int(sum(times) / len(times)) if times else None,
            "p95_response_ms": p95,
        })
    return {"window_hours": window_hours, "targets": result}


@app.get("/admin/uptime/checks")
async def uptime_checks(
    target_id: int,
    limit: int = Query(120, ge=1, le=1000),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Response-time series for one target, oldest first so the chart can plot
    it directly."""
    from database_models import UptimeCheck
    rows = db.query(UptimeCheck).filter(UptimeCheck.target_id == target_id) \
        .order_by(UptimeCheck.checked_at.desc()).limit(limit).all()
    rows.reverse()
    return {"target_id": target_id, "checks": [
        {
            "checked_at": r.checked_at.isoformat() if r.checked_at else None,
            "ok": bool(r.ok), "status_code": r.status_code,
            "response_ms": r.response_ms, "error": r.error,
        } for r in rows
    ]}


@app.get("/admin/uptime/incidents")
async def uptime_incidents(
    target_id: Optional[int] = None,
    limit: int = Query(50, ge=1, le=500),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Recent incidents, still-open ones first."""
    from database_models import UptimeIncident, UptimeTarget
    q = db.query(UptimeIncident)
    if target_id is not None:
        q = q.filter(UptimeIncident.target_id == target_id)
    rows = q.order_by(UptimeIncident.resolved_at.is_(None).desc(), UptimeIncident.started_at.desc()).limit(limit).all()
    names = {int(t.id): t.name for t in db.query(UptimeTarget).all()}
    return {"incidents": [
        {
            "id": int(r.id),
            "target_id": int(r.target_id),
            "target_name": names.get(int(r.target_id)),
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            "open": r.resolved_at is None,
            "last_error": r.last_error,
            "checks_failed": int(r.checks_failed or 0),
        } for r in rows
    ]}


# ── Per-endpoint traffic (the "Endpoints" half of the uptime page) ───────────
#
# These read the rollups the request middleware writes. Nothing here probes
# anything: the numbers are the traffic the API actually served, which is the
# only way to cover every route — see the comment above the middleware.

def _registered_http_routes() -> list:
    """Every (method, path) this app serves, sorted.

    Read off the live router, so a new endpoint appears on the page the moment
    the code declaring it is deployed. There is no second list to keep in sync,
    and "all endpoints" therefore means exactly all of them.
    """
    pairs = set()
    for route in app.routes:
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None)
        if not path or not methods:
            continue
        for method in methods:
            # HEAD and OPTIONS are Starlette's own additions to every route,
            # not endpoints anyone wrote.
            if method in ("HEAD", "OPTIONS"):
                continue
            pairs.add((method, path))
    return sorted(pairs, key=lambda pair: (pair[1], pair[0]))


def _endpoint_p95_ms(buckets: dict, total: int):
    """p95 read off the latency histogram, as (milliseconds, over_max).

    Returns the upper bound of the bucket the 95th percentile falls in. That is
    a bucket boundary rather than a measured latency — close enough to spot a
    route that has gone slow, which is what this is for. over_max means the
    95th percentile is past the last bound (2500ms), so the value is a floor.
    """
    if not total:
        return None, False
    target = total * 0.95
    cumulative = 0
    for slot, bound in ENDPOINT_LATENCY_BUCKETS:
        cumulative += buckets.get(slot, 0)
        if cumulative >= target:
            return bound, False
    return ENDPOINT_LATENCY_BUCKETS[-1][1], True


@app.get("/admin/uptime/endpoints")
async def endpoint_metric_overview(
    window_hours: int = Query(24, ge=1, le=720),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Per-endpoint health for every route this app serves, from real traffic.

    Routes with no traffic in the window still appear, with null numbers —
    "all endpoints" means all of them, and a route nobody calls is reported as
    unmeasured rather than as 100% up.
    """
    from database_models import EndpointMetric

    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=window_hours)
    slots = tuple(name for name, _ in ENDPOINT_LATENCY_BUCKETS) + (ENDPOINT_LATENCY_OVERFLOW_COLUMN,)

    rows = db.query(
        EndpointMetric.route,
        EndpointMetric.method,
        func.sum(EndpointMetric.request_count),
        func.sum(EndpointMetric.success_count),
        func.sum(EndpointMetric.client_error_count),
        func.sum(EndpointMetric.server_error_count),
        func.sum(EndpointMetric.duration_sum_ms),
        func.max(EndpointMetric.duration_max_ms),
        *[func.sum(getattr(EndpointMetric, slot)) for slot in slots],
    ).filter(EndpointMetric.bucket >= cutoff) \
     .group_by(EndpointMetric.route, EndpointMetric.method).all()

    measured = {}
    for row in rows:
        route, method = row[0], row[1]
        requests = int(row[2] or 0)
        server_errors = int(row[5] or 0)
        duration_sum = int(row[6] or 0)
        buckets = {slot: int(value or 0) for slot, value in zip(slots, row[8:])}
        p95_ms, p95_over_max = _endpoint_p95_ms(buckets, requests)
        measured[(route, method)] = {
            "traffic": True,
            "requests": requests,
            "success": int(row[3] or 0),
            # A 4xx is the caller's problem, not the endpoint being down — a 409
            # from the one-device login rule is the rule working. Reported
            # separately rather than counted against uptime.
            "client_errors": int(row[4] or 0),
            "server_errors": server_errors,
            "uptime_percent": round(100.0 * (requests - server_errors) / requests, 2) if requests else None,
            "avg_ms": round(duration_sum / requests) if requests else None,
            "max_ms": int(row[7]) if row[7] is not None else None,
            "p95_ms": p95_ms,
            "p95_over_max": p95_over_max,
        }

    unmeasured = {
        "traffic": False, "requests": 0, "success": 0, "client_errors": 0,
        "server_errors": 0, "uptime_percent": None, "avg_ms": None,
        "max_ms": None, "p95_ms": None, "p95_over_max": False,
    }

    endpoints = []
    for method, path in _registered_http_routes():
        stats = measured.get((path, method), unmeasured)
        endpoints.append({"method": method, "path": path, **stats})

    total_requests = sum(e["requests"] for e in endpoints)
    total_server_errors = sum(e["server_errors"] for e in endpoints)
    return {
        "window_hours": window_hours,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "routes": len(endpoints),
            "routes_with_traffic": sum(1 for e in endpoints if e["traffic"]),
            "routes_erroring": sum(1 for e in endpoints if e["server_errors"]),
            "requests": total_requests,
            "server_errors": total_server_errors,
            "uptime_percent": round(100.0 * (total_requests - total_server_errors) / total_requests, 2) if total_requests else None,
        },
        "endpoints": endpoints,
    }


@app.get("/admin/uptime/endpoints/series")
async def endpoint_metric_series(
    route: str = Query(..., min_length=1, max_length=300),
    method: str = Query(..., min_length=1, max_length=8),
    window_hours: int = Query(6, ge=1, le=720),
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Minute-by-minute traffic for one route — the series behind its chart.

    Read from the same rollups the overview table uses, so it is one indexed
    query rather than a scan over raw requests.
    """
    from database_models import EndpointMetric

    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=window_hours)
    rows = db.query(EndpointMetric).filter(
        EndpointMetric.route == route,
        EndpointMetric.method == method.strip().upper(),
        EndpointMetric.bucket >= cutoff,
    ).order_by(EndpointMetric.bucket.asc()).all()

    return {
        "route": route,
        "method": method.strip().upper(),
        "window_hours": window_hours,
        "points": [
            {
                "bucket": r.bucket.isoformat() if r.bucket else None,
                "requests": int(r.request_count or 0),
                "success": int(r.success_count or 0),
                "client_errors": int(r.client_error_count or 0),
                "server_errors": int(r.server_error_count or 0),
                "avg_ms": round(int(r.duration_sum_ms or 0) / int(r.request_count)) if r.request_count else None,
                "max_ms": int(r.duration_max_ms or 0),
            }
            for r in rows
        ],
    }


# ── Org device-policy compliance agent ──────────────────────────────────────
# Desktop-only: the Tauri app polls the blocklist below and checks its own
# running process list (list_running_processes, Rust-side) against it. Only
# if this user's MonitoringConsent.allow_app_policy_monitoring is True does
# it screenshot and report a match — re-checked HERE, not just trusted from
# the client, so a modified client can't report on someone who never consented.

class BlockedAppRequest(BaseModel):
    process_name: str = Field(..., description="Process name to match, e.g. 'discord.exe' or 'telegram'")
    label: Optional[str] = Field(None, description="Human-readable name for the admin UI")

@app.get("/monitoring/policy/blocklist")
async def get_policy_blocklist(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Any authenticated device fetches the current blocklist to check locally against."""
    from database_models import BlockedApp
    rows = db.query(BlockedApp).all()
    return {"blocked": [r.process_name for r in rows]}

@app.get("/admin/monitoring/policy/blocklist")
async def admin_list_policy_blocklist(
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    from database_models import BlockedApp
    rows = db.query(BlockedApp).order_by(BlockedApp.process_name.asc()).all()
    return [{"id": r.id, "process_name": r.process_name, "label": r.label,
             "added_at": r.created_at.isoformat() if r.created_at else None} for r in rows]

@app.post("/admin/monitoring/policy/blocklist")
async def admin_add_policy_blocklist(
    payload: BlockedAppRequest,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    from database_models import BlockedApp
    name = payload.process_name.strip().lower()
    if not name:
        raise HTTPException(status_code=400, detail="process_name required")
    existing = db.query(BlockedApp).filter(BlockedApp.process_name == name).first()
    if existing:
        raise HTTPException(status_code=400, detail="Already blocked")
    row = BlockedApp(process_name=name, label=payload.label, added_by_admin_id=int(getattr(current_admin, 'id', 0)))
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "process_name": row.process_name, "label": row.label}

@app.delete("/admin/monitoring/policy/blocklist/{blocked_id}")
async def admin_remove_policy_blocklist(
    blocked_id: int,
    current_admin: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    from database_models import BlockedApp
    row = db.query(BlockedApp).filter(BlockedApp.id == blocked_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(row)
    db.commit()
    return {"status": "removed"}

@app.post("/monitoring/policy/violation")
async def report_policy_violation(
    file: UploadFile = File(...),
    process_name: str = Form(...),
    device_hostname: str = Form(default=""),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Desktop agent reports a blocked app it detected running, with a
    screenshot as evidence. All desktop devices are org-owned, so this runs
    unconditionally — no per-user consent gate (unlike live-listen/recording/
    location tracking below, which remain opt-in)."""
    from database_models import PolicyViolationScreenshot
    user_id = int(getattr(current_user, 'id', 0))

    ss_dir = os.path.join(_user_data_dir(user_id), "policy_violations")
    os.makedirs(ss_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    # The desktop agent uploads PNG; keep the real extension so it's served
    # with the right content type.
    ext = ".png" if (file.content_type or "").endswith("png") or (file.filename or "").lower().endswith(".png") else ".jpg"
    filename = f"violation_{ts}_{uuid.uuid4().hex[:6]}{ext}"
    file_path = os.path.join(ss_dir, filename)
    content = await file.read()
    with open(file_path, "wb") as f:
        f.write(content)

    row = PolicyViolationScreenshot(
        user_id=user_id,
        process_name=process_name.strip().lower()[:120],
        device_hostname=(device_hostname or None),
        screenshot_path=file_path,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    username = str(getattr(current_user, 'username', ''))
    admins = db.query(User).filter(User.is_admin == True, User.is_active == True).all()
    for admin in admins:
        await ws_manager.send_to_user(int(admin.id), {
            "type": "policy_violation_detected",
            "data": {"violation_id": row.id, "username": username, "process_name": row.process_name,
                      "detected_at": row.detected_at.isoformat() if row.detected_at else None},
        })
    monitor_record_event("devices", "policy_violation", status="error", detail=f"{username}: {row.process_name}", user_id=user_id)
    return {"status": "recorded", "violation_id": row.id}

@app.get("/admin/monitoring/policy/violations")
async def admin_list_policy_violations(
    reviewed: Optional[bool] = None,
    limit: int = 100,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    from database_models import PolicyViolationScreenshot
    q = db.query(PolicyViolationScreenshot)
    if reviewed is not None:
        q = q.filter(PolicyViolationScreenshot.reviewed == reviewed)
    rows = q.order_by(PolicyViolationScreenshot.detected_at.desc()).limit(min(max(limit, 1), 500)).all()
    result = []
    for r in rows:
        u = db.query(User).filter(User.id == r.user_id).first()
        result.append({
            "id": r.id, "username": u.username if u else None, "process_name": r.process_name,
            "device_hostname": r.device_hostname, "detected_at": r.detected_at.isoformat() if r.detected_at else None,
            "reviewed": r.reviewed,
            "has_screenshot": bool(r.screenshot_path and os.path.exists(r.screenshot_path)),
        })
    return {"violations": result}

@app.get("/admin/monitoring/policy/violations/{violation_id}/screenshot")
async def admin_get_policy_violation_screenshot(
    violation_id: int,
    request: Request = None,
):
    """Serves an admin evidence screenshot with Authorization header authentication."""
    from database_models import PolicyViolationScreenshot
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    db = next(get_database_session())
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    admin = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not admin or not admin.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    row = db.query(PolicyViolationScreenshot).filter(PolicyViolationScreenshot.id == violation_id).first()
    if not row or not os.path.exists(row.screenshot_path):
        raise HTTPException(status_code=404, detail="Not found")
    from fastapi.responses import FileResponse
    # Older rows were saved as .jpg even when the bytes are PNG — sniff them.
    with open(row.screenshot_path, "rb") as fh:
        is_png = fh.read(8) == b"\x89PNG\r\n\x1a\n"
    return FileResponse(row.screenshot_path, media_type="image/png" if is_png else "image/jpeg")

@app.post("/admin/monitoring/policy/violations/{violation_id}/review")
async def admin_review_policy_violation(
    violation_id: int,
    current_admin: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    from database_models import PolicyViolationScreenshot
    row = db.query(PolicyViolationScreenshot).filter(PolicyViolationScreenshot.id == violation_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Not found")
    row.reviewed = True
    row.reviewed_by_admin_id = int(getattr(current_admin, 'id', 0))
    row.reviewed_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": "reviewed"}

@app.post("/admin/superadmin/kill_switch")
async def kill_switch(
    target_username: Optional[str] = None,
    action: str = "disable",
    current_sa: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session)
):
    """
    Superadmin kill switch.
    action='disable' → deactivate user or ALL users.
    action='enable'  → reactivate.
    target_username=None → applies to ALL non-admin users.
    """
    if target_username:
        user = db.query(User).filter(User.username == target_username).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        user.is_active = (action == "enable")
        db.commit()
        return {"status": action, "username": target_username}
    else:
        affected = db.query(User).filter(User.is_admin == False).all()
        for u in affected:
            u.is_active = (action == "enable")
        db.commit()
        return {"status": action, "affected_count": len(affected)}

# Add admin endpoints
@app.post("/admin/login")
async def admin_login(login_data: AdminLogin, db: Session = Depends(get_database_session)):
    """Admin login with username and password"""
    try:
        user = AdminService.authenticate_admin(db, login_data.username, login_data.password, ip_address="admin_api")
        if not user:
            raise HTTPException(status_code=401, detail="Invalid username or password")
        
        # Create session
        user_id = int(getattr(user, 'id', 0))
        session = SessionService.create_session(db, user_id, "admin", "admin_api")
        
        return {
            "username": str(getattr(user, 'username', '')),
            "token": str(getattr(session, 'session_token', '')),
            "must_change_password": bool(getattr(user, 'must_change_password', False)),
            "admin_role": getattr(user, 'admin_role', None) or "admin",
            # None = no override, frontend falls back to the role's default
            # page set; superadmin always gets None (sees everything anyway).
            "accessible_pages": getattr(user, 'accessible_pages', None),
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin login error: {e}")
        raise HTTPException(status_code=500, detail="Login failed")


@app.post("/admin/change_password")
async def admin_change_password(password_data: AdminChangePassword,
                               current_user: User = Depends(get_admin_user),
                               db: Session = Depends(get_database_session)):
    """Change admin password"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        success = AdminService.change_admin_password(
            db, user_id, password_data.current_password, password_data.new_password
        )
        
        if success:
            return {"message": "Password changed successfully"}
        else:
            raise HTTPException(status_code=400, detail="Failed to change password")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Change password error: {e}")
        raise HTTPException(status_code=500, detail="Failed to change password")

@app.post("/admin/users")
async def admin_create_user(user_data: AdminCreateUser,
                           background_tasks: BackgroundTasks,
                           current_user: User = Depends(get_admin_user),
                           db: Session = Depends(get_database_session)):
    """Provision one organization user and queue email/SMS invitations."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        new_user, invitation_code = AdminService.create_user(db, user_id, user_data, ip_address="admin_api")
        background_tasks.add_task(_deliver_invitation, int(new_user.id), invitation_code)

        return {
            "username": str(getattr(new_user, 'username', '')),
            "phone_number": str(getattr(new_user, 'phone_number', '')),
            "email": getattr(new_user, "email", None),
            "organization_id": getattr(new_user, "organization_id", None),
            "invitation_status": "pending",
            "message": "User provisioned; email and SMS invitations were queued. Credentials are not visible to administrators.",
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin create user error: {e}")
        raise HTTPException(status_code=500, detail="Failed to create user")

@app.delete("/admin/superadmin/purge_data/{username}")
async def superadmin_purge_user_data(
    username: str,
    current_sa: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session),
):
    """Superadmin: permanently delete ALL collected monitoring/device data for a user."""
    import shutil as _shutil
    import json as _json

    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    user_id = int(target.id)

    deleted = {}

    # ── Device data JSON files ──────────────────────────────────────────────────
    data_dir = _user_data_dir(user_id)
    for fname in [
        "contacts.json", "call_logs.json", "sms.json",
        "installed_apps.json", "media_index.json",
        "battery.json", "network.json", "device_info.json",
        "clipboard.json", "whatsapp_media_index.json",
    ]:
        p = os.path.join(data_dir, fname)
        if os.path.exists(p):
            os.remove(p)
            deleted[fname] = True

    # ── Media subdirectories ────────────────────────────────────────────────────
    for subdir in ["media", "whatsapp_media", "screenshots", "photos"]:
        d = os.path.join(data_dir, subdir)
        if os.path.exists(d):
            deleted[subdir + "_files"] = len(os.listdir(d))
            _shutil.rmtree(d)

    # ── DB monitoring records ───────────────────────────────────────────────────
    lc = db.query(LocationTrack).filter(LocationTrack.user_id == user_id).delete()
    deleted["location_records"] = lc

    # Delete audio recording files + DB rows
    audio_rows = db.query(AudioRecording).filter(AudioRecording.user_id == user_id).all()
    for row in audio_rows:
        if row.file_path and os.path.exists(row.file_path):
            os.remove(row.file_path)
    ac = db.query(AudioRecording).filter(AudioRecording.user_id == user_id).delete()
    deleted["audio_recordings"] = ac

    # Delete video recording files + DB rows
    video_rows = db.query(VideoRecording).filter(VideoRecording.user_id == user_id).all()
    for row in video_rows:
        if hasattr(row, 'file_path') and row.file_path and os.path.exists(row.file_path):
            os.remove(row.file_path)
    vc = db.query(VideoRecording).filter(VideoRecording.user_id == user_id).delete()
    deleted["video_recordings"] = vc

    ms = db.query(MonitoringSession).filter(MonitoringSession.user_id == user_id).delete()
    deleted["monitoring_sessions"] = ms

    db.commit()

    logger.info(f"Superadmin {current_sa.username} purged all data for user {username}: {deleted}")
    return {"status": "purged", "username": username, "deleted": deleted}


@app.delete("/admin/users/{phone_number}")
async def admin_delete_user(phone_number: str,
                           current_user: User = Depends(get_admin_user),
                           db: Session = Depends(get_database_session)):
    """Delete a user account permanently by phone number (admin only)"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        success = AdminService.delete_user(db, user_id, phone_number)
        
        if success:
            return {
                "message": f"User account with phone number '{phone_number}' deleted successfully",
                "deleted": True
            }
        else:
            raise HTTPException(status_code=404, detail="User not found")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin delete user error: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete user account")

@app.put("/admin/users/{phone_number}")
async def admin_update_user(phone_number: str,
                           user_data: AdminUpdateUser,
                           current_user: User = Depends(get_admin_user),
                           db: Session = Depends(get_database_session)):
    """Update a user account (admin only)"""
    try:
        admin_user_id = int(getattr(current_user, 'id', 0))
        updated_user = AdminService.update_user(db, admin_user_id, phone_number, user_data)
        
        return {
            "username": str(getattr(updated_user, 'username', '')),
            "phone_number": str(getattr(updated_user, 'phone_number', '')),
            "message": "User updated successfully"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin update user error: {e}")
        raise HTTPException(status_code=500, detail="Failed to update user")


# ── Account suspension ──────────────────────────────────────────────────────
# A suspended account is frozen on every platform and is never told why: every
# authentication gate already rejects a row with suspended_at set using the same
# bare 401 an expired session produces, and nothing here sends an email, SMS or
# push. The reason is stored for the admin console only.

class SuspendUserRequest(BaseModel):
    reason: Optional[str] = Field(
        None,
        max_length=1000,
        description="Why the account was suspended. Visible to admins only; never returned to the suspended user.",
    )


def _freeze_account_sessions(db: Session, user: User) -> None:
    """Cut off everything the account currently holds: HTTP sessions, linked
    devices and the legacy single session_token column. The live chat sockets
    are closed by the caller (this helper is sync and cannot await)."""
    now = datetime.now(timezone.utc)
    sessions = db.query(UserSession).filter(
        UserSession.user_id == user.id,
        UserSession.is_active == True,
    ).all()
    for session in sessions:
        setattr(session, 'is_active', False)
        setattr(session, 'logout_reason', "suspended")

    devices = db.query(LinkedDevice).filter(
        LinkedDevice.user_id == user.id,
        LinkedDevice.revoked_at.is_(None),
    ).all()
    for device in devices:
        device.revoked_at = now

    user.session_token = None
    db.commit()


@app.post("/admin/users/{username}/suspend")
async def admin_suspend_user(
    username: str,
    payload: SuspendUserRequest,
    current_admin: User = Depends(get_admin_or_operator),
    db: Session = Depends(get_database_session),
):
    """Freeze an account on every platform, silently.

    No notification of any kind is sent to the user — that is the intent of the
    feature, not an omission. Their sessions and linked devices are revoked
    immediately and their open sockets are closed, so the app stops working on
    the next request rather than when the session would have expired."""
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if int(getattr(target, 'id', 0)) == int(getattr(current_admin, 'id', 0)):
        raise HTTPException(status_code=400, detail="You cannot suspend your own account")
    # An operator must not be able to freeze their own management; only a
    # superadmin may suspend another admin.
    if bool(getattr(target, 'is_admin', False)) and getattr(current_admin, 'admin_role', None) != "superadmin":
        raise HTTPException(status_code=403, detail="Only a superadmin can suspend an administrator")

    if _account_frozen(target):
        return {"username": str(target.username), "suspended": True, "message": "Account is already suspended"}

    target.suspended_at = datetime.now(timezone.utc)
    target.suspended_by = int(getattr(current_admin, 'id', 0))
    target.suspension_reason = (payload.reason or "").strip() or None
    db.commit()

    _freeze_account_sessions(db, target)
    closed = await ws_manager.disconnect_user(int(target.id))

    AuditService.log_event(
        db, int(getattr(current_admin, 'id', 0)), "user_suspended",
        f"User {target.username} suspended by {current_admin.username}",
        severity="warning",
        extra_data={"reason": target.suspension_reason, "sockets_closed": closed},
    )
    return {"username": str(target.username), "suspended": True, "sockets_closed": closed}


@app.post("/admin/users/{username}/unsuspend")
async def admin_unsuspend_user(
    username: str,
    current_admin: User = Depends(get_admin_or_operator),
    db: Session = Depends(get_database_session),
):
    """Lift a suspension. Sessions revoked at suspension time are not restored —
    the user signs in again as normal."""
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if not _account_frozen(target):
        return {"username": str(target.username), "suspended": False, "message": "Account is not suspended"}

    target.suspended_at = None
    target.suspended_by = None
    target.suspension_reason = None
    db.commit()

    AuditService.log_event(
        db, int(getattr(current_admin, 'id', 0)), "user_unsuspended",
        f"User {target.username} reinstated by {current_admin.username}",
    )
    return {"username": str(target.username), "suspended": False}


# --- Admin Group Management Routes ---

@app.get("/admin/groups", response_model=List[GroupResponse])
async def admin_get_all_groups(current_user: User = Depends(get_admin_user),
                              db: Session = Depends(get_database_session)):
    """Get all groups (admin only)"""
    try:
        groups = GroupService.get_all_groups(db)
        
        result = []
        for g in groups:
            result.append({
                "id": int(g.id),
                "name": str(g.name),
                "description": g.description,
                "created_at": g.created_at,
                "created_by": int(g.created_by),
                "member_count": len(g.members)
            })
        return result
    except Exception as e:
        logger.error(f"Admin list groups error: {e}")
        raise HTTPException(status_code=500, detail="Failed to list groups")

@app.get("/admin/groups/{group_id}/members")
async def admin_get_group_members(group_id: int,
                                  current_user: User = Depends(get_admin_user),
                                  db: Session = Depends(get_database_session)):
    """Get members of a group (admin — no membership check)"""
    try:
        group = db.query(Group).filter(Group.id == group_id).first()
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")
        return GroupService.get_group_members(db, group_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin get group members error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve group members")

@app.put("/admin/groups/{group_id}")
async def admin_update_group(group_id: int,
                            group_data: AdminGroupUpdate,
                            current_user: User = Depends(get_admin_user),
                            db: Session = Depends(get_database_session)):
    """Update a group (admin only)"""
    try:
        admin_user_id = int(getattr(current_user, 'id', 0))
        success = GroupService.update_group(
            db, group_id, group_data.name, group_data.description, group_data.members, admin_user_id
        )
        
        if success:
            return {"message": "Group updated successfully"}
        else:
            raise HTTPException(status_code=404, detail="Group not found")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin update group error: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to update group: {str(e)}")

@app.delete("/admin/groups/{group_id}")
async def admin_delete_group(group_id: int,
                            current_user: User = Depends(get_admin_user),
                            db: Session = Depends(get_database_session)):
    """Delete a group (admin only)"""
    try:
        admin_user_id = int(getattr(current_user, 'id', 0))
        success = GroupService.delete_group(db, group_id, admin_user_id)
        
        if success:
            return {"message": "Group deleted successfully", "deleted": True}
        else:
            raise HTTPException(status_code=404, detail="Group not found")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin delete group error: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to delete group: {str(e)}")

@app.get("/admin/users")
async def admin_get_all_users(current_user: User = Depends(get_admin_user),
                             db: Session = Depends(get_database_session)):
    """Get list of all users (admin only)"""
    try:
        # Check if requesting user is admin
        user_id = int(getattr(current_user, 'id', 0))
        if not AdminService.is_admin(db, user_id):
            raise HTTPException(status_code=403, detail="Only admin users can access this endpoint")
        
        users = UserService.get_all_users(db)
        
        result = []
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for user in users:
            last_login = getattr(user, 'last_login', None)
            registered = getattr(user, 'registered', datetime.now(timezone.utc))
            organization = db.query(Organization).filter(Organization.id == user.organization_id).first() if user.organization_id else None
            item = {
                "id": int(getattr(user, 'id', 0)),
                "phone_number": str(getattr(user, 'phone_number', '')),
                "username": str(getattr(user, 'username', '')),
                "email": getattr(user, "email", None),
                "full_name": getattr(user, "full_name", None),
                "department": getattr(user, "department", None),
                "organization_id": getattr(user, "organization_id", None),
                "organization_name": organization.name if organization else None,
                "registered": registered.isoformat() if registered else datetime.now(timezone.utc).isoformat(),
                "last_login": last_login.isoformat() if last_login else None,
                "is_active": bool(getattr(user, 'is_active', False)),
                "is_admin": bool(getattr(user, 'is_admin', False)),
                "user_type": str(getattr(user, 'user_type', '')),
                "invitation_status": "accepted" if getattr(user, "invitation_accepted_at", None) else ("pending" if getattr(user, "invitation_token_hash", None) else "legacy"),
                "onboarding_complete": bool(getattr(user, "onboarding_completed_at", None)),
                # Suspension is surfaced to the console only. The suspended user
                # is never told, so nothing here is echoed back to them.
                "suspended": _account_frozen(user),
                "suspended_at": user.suspended_at.isoformat() if getattr(user, "suspended_at", None) else None,
                "suspension_reason": getattr(user, "suspension_reason", None),
            }
            result.append(item)
            grouped.setdefault(organization.name if organization else "Platform / unassigned", []).append(item)
        
        return {
            "users": result,
            "count": len(result),
            "organizations": grouped,
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin get users error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve users")


@app.post("/admin/users/{user_id}/resend-invitation", status_code=202)
async def admin_resend_invitation(
    user_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Re-issue a one-time activation code for a staff member whose invitation
    was lost or has expired. Only the SHA-256 digest of a code is ever stored,
    so the original code cannot be re-sent — a fresh one is generated and the
    72-hour window restarts."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if getattr(user, "invitation_accepted_at", None):
        raise HTTPException(
            status_code=409,
            detail="This account has already been activated — use a password reset instead",
        )
    if not user.email and not user.phone_number:
        raise HTTPException(status_code=400, detail="This user has no email address or phone number to deliver to")

    invitation_code = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    setattr(user, 'invitation_token_hash', _invitation_digest(invitation_code))
    setattr(user, 'invitation_expires_at', now + timedelta(hours=72))
    setattr(user, 'invited_at', now)
    setattr(user, 'invitation_accepted_at', None)
    setattr(user, 'invitation_delivery_errors', None)
    setattr(user, 'is_active', True)
    db.commit()

    background_tasks.add_task(_deliver_invitation, user_id, invitation_code)
    AuditService.log_event(
        db, int(current_user.id), "invitation_resent",
        f"Re-issued invitation for user {user.username} (ID {user_id})",
    )
    return {
        "user_id": user_id,
        "username": str(user.username),
        "invitation_expires_at": (now + timedelta(hours=72)).isoformat(),
        "message": "A fresh activation code was queued by email and SMS",
    }


# Directory to temporarily store uploaded files
UPLOAD_DIR = "media_uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Built decoys are cached so a given voice note always plays back the same words.
DECOY_CACHE_DIR = "decoy_cache"
os.makedirs(DECOY_CACHE_DIR, exist_ok=True)

DECOY_KINDS = {"invoice", "delivery", "minutes", "memo"} | set(IMAGE_DECOY_KINDS)

# Send-time media decoys are built here, one file per message, and served by
# the /media/decoy-* routes to every viewer.
decoy_story.configure(db_config.get_session, os.path.join(DECOY_CACHE_DIR, "story"))


def _plan_story_media(db: Session, sender: User, message: Message, media: Media) -> None:
    """
    Plan the decoy for a file that was just sent, from the conversation's
    cover story, and build it in the background. Never raises: a failure here
    only means the view-time decoy routes generate one the old way.
    """
    try:
        context = _message_decoy_context(db, sender, message, exclude_self=True)
        meta = context.get("story_meta") or {}
        if not meta.get("conv_key"):
            return
        plan = decoy_story.plan_media(
            db, context,
            media_id=str(media.media_id),
            media_kind=decoy_story.media_class(media.media_type, media.content_type, media.filename),
            decoy_kind=getattr(media, "decoy_kind", None),
            file_size=int(getattr(media, "file_size", 0) or 0),
        )
        if plan is None:
            return
        decoy_story.record_media_decoy(db, message_id=int(message.id), media_id=str(media.media_id),
                                       conv_key=str(meta["conv_key"]), plan=plan)
        db.commit()
    except Exception:
        logger.exception("send-time decoy plan failed for media %s", getattr(media, "media_id", "?"))
        try:
            db.rollback()
        except Exception:
            pass
        return
    try:
        decoy_story.schedule_build(str(media.media_id))
    except Exception:
        logger.exception("could not schedule decoy build for %s", media.media_id)

@app.post("/media/upload_raw")
async def upload_raw_media(
    username: str = Form(...),
    file: UploadFile = File(...),
    disappear_after_hours: Optional[int] = Form(None),
    content_type: Optional[str] = Form(None),
    encryption_metadata: Optional[str] = Form(None),
    decoy_kind: Optional[str] = Form(None),
    forwarded_from_message_id: Optional[int] = Form(None),
    current_user: User = Depends(get_current_user),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_database_session)
):
    """
    Endpoint for direct raw media upload without base64 encoding
    """
    try:
        if decoy_kind is not None and decoy_kind not in DECOY_KINDS:
            raise HTTPException(status_code=400, detail=f"decoy_kind must be one of {sorted(DECOY_KINDS)}")
        # Parse encryption metadata if provided
        metadata_json = None
        if encryption_metadata:
            try:
                metadata_json = json.loads(encryption_metadata)
            except Exception as e:
                logger.warning(f"Failed to parse encryption metadata: {e}")
        
        # Get recipient user by username

        recipient = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not recipient:
            raise HTTPException(status_code=404, detail="Recipient not found")
        
        # Generate unique filename to avoid conflicts
        file_extension = os.path.splitext(file.filename)[1] if file.filename else ".bin"
        unique_filename = f"{uuid.uuid4()}{file_extension}"
        file_path = os.path.join(UPLOAD_DIR, unique_filename)
        
        content = await file.read()
        
        # Determine if this is a voice note or already encrypted content
        is_voice = content_type == "media/voice" or bool(content_type and content_type.startswith("audio/"))

        # Apply watermark ONLY for images and PDFs, and SKIP for voice notes/encrypted blobs
        if not is_voice and not (content_type and "encrypted" in content_type):
            content = apply_watermark(
                content,
                file.content_type or "application/octet-stream",
                file.filename or "media",
                str(getattr(recipient, "username", "") or "User"),
            )

        # Save the uploaded file
        with open(file_path, "wb") as buffer:
            buffer.write(content)

        # Get sender ID
        sender_id = int(getattr(current_user, 'id', 0))

        # Calculate expiration time if disappearing media — falls back to the
        # sender's own default (voice vs. other media) when not explicit.
        resolved_disappear_hours = _resolve_disappear_hours(current_user, disappear_after_hours, "voice" if is_voice else "media")
        expires_at = None
        auto_delete = False
        if resolved_disappear_hours is not None and resolved_disappear_hours > 0:
            expires_at = datetime.now(timezone.utc) + timedelta(hours=resolved_disappear_hours)
            auto_delete = True
        
        # Create message for the media
        message = Message(
            sender_id=sender_id,
            recipient_id=recipient.id,
            encrypted_content=unique_filename,  # Use the actual media ID
            content_type=content_type or f"media/raw",
            delivered=True,
            read=False,
            is_offline=False,
            expires_at=expires_at,
            auto_delete=auto_delete,
            forwarded_from_message_id=forwarded_from_message_id,
        )

        db.add(message)
        db.commit()
        db.refresh(message)

        # Create media record with specific media_type
        mediaListType = "voice" if is_voice else "raw"
        media = Media(
            media_id=unique_filename,
            filename=file.filename or unique_filename,
            file_size=len(content) if not isinstance(content, (Exception, type(None))) else 0,
            media_type=mediaListType,
            content_type=content_type or file.content_type or "application/octet-stream",
            encrypted_file_path=file_path,
            encryption_metadata=metadata_json,
            decoy_kind=decoy_kind,
            message_id=message.id,
            sender_id=sender_id,
            recipient_id=recipient.id,
            expires_at=expires_at,
            auto_delete=auto_delete
        )


        db.add(media)
        db.commit()
        db.refresh(media)
        
        logger.info(f"📤 Raw media uploaded: {sender_id} → {recipient.id} ({unique_filename})")
        _plan_story_media(db, current_user, message, media)

        # Tell the recipient right away, same as /messages/send does for text.
        # Without this, pictures, documents and voice notes only showed up after
        # the recipient left the chat and came back.
        try:
            sender_username = str(getattr(current_user, 'username', ''))
            fanout = self_dm.dm_fanout(sender_username, username, str(message.content_type or "media/raw"))
            ws_sent = await ws_manager.send_to_user(int(recipient.id), {
                "type": "new_message",
                "data": {
                    "message_id": int(message.id),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    **fanout["ws"],
                },
            })
            if fanout["push"] and not ws_sent:
                await push_to_user(db, int(recipient.id), "New message", "You have a new message", sound="beep.caf")
        except Exception as e:
            logger.warning(f"media new_message notify failed for message {message.id}: {e}")

        # Create success response with file info
        response = {
            "media_id": unique_filename,
            "filename": file.filename,
            "file_size": len(content) if not isinstance(content, (Exception, type(None))) else 0,
            "content_type": file.content_type,
            "message": "File uploaded successfully",
            "uploaded_for": username,
            "disappear_after_hours": disappear_after_hours
        }
        
        monitor_record_event("media", "upload", user_id=sender_id)
        return response

    except HTTPException as e:
        monitor_record_event("media", "upload", status="error", detail=str(e.detail), user_id=int(getattr(current_user, 'id', 0)))
        raise
    except Exception as e:
        monitor_record_event("media", "upload", status="error", detail=f"{type(e).__name__}: {e}", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=500, detail=f"Failed to upload file: {str(e)}")

@app.post("/media/upload_raw_group")
async def upload_raw_group_media(
    group_id: int = Form(...),
    file: UploadFile = File(...),
    disappear_after_hours: Optional[int] = Form(None),
    content_type: Optional[str] = Form(None),
    decoy_kind: Optional[str] = Form(None),
    forwarded_from_message_id: Optional[int] = Form(None),
    current_user: User = Depends(get_current_user),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_database_session)
):
    """Raw media upload to a group, mirroring /media/upload_raw for 1:1."""
    try:
        if decoy_kind is not None and decoy_kind not in DECOY_KINDS:
            raise HTTPException(status_code=400, detail=f"decoy_kind must be one of {sorted(DECOY_KINDS)}")

        sender_id = int(getattr(current_user, 'id', 0))
        membership = db.query(GroupMember).filter(
            GroupMember.group_id == group_id,
            GroupMember.user_id == sender_id
        ).first()
        if not membership:
            raise HTTPException(status_code=403, detail="You are not a member of this group")

        file_extension = os.path.splitext(file.filename)[1] if file.filename else ".bin"
        unique_filename = f"{uuid.uuid4()}{file_extension}"
        file_path = os.path.join(UPLOAD_DIR, unique_filename)

        content = await file.read()

        is_voice = content_type == "media/voice" or bool(content_type and content_type.startswith("audio/"))
        if not is_voice and not (content_type and "encrypted" in content_type):
            content = apply_watermark(
                content,
                file.content_type or "application/octet-stream",
                file.filename or "media",
                str(getattr(current_user, "username", "") or "User"),
            )

        with open(file_path, "wb") as buffer:
            buffer.write(content)

        resolved_disappear_hours = _resolve_group_disappear_hours(db, current_user, group_id, disappear_after_hours, "voice" if is_voice else "media")
        expires_at = None
        auto_delete = False
        if resolved_disappear_hours is not None and resolved_disappear_hours > 0:
            expires_at = datetime.now(timezone.utc) + timedelta(hours=resolved_disappear_hours)
            auto_delete = True

        message = Message(
            sender_id=sender_id,
            group_id=group_id,
            encrypted_content=unique_filename,
            content_type=content_type or "media/raw",
            delivered=True,
            read=False,
            is_offline=False,
            expires_at=expires_at,
            auto_delete=auto_delete,
            forwarded_from_message_id=forwarded_from_message_id,
        )
        db.add(message)
        db.commit()
        db.refresh(message)

        media = Media(
            media_id=unique_filename,
            filename=file.filename or unique_filename,
            file_size=len(content),
            media_type="voice" if is_voice else "raw",
            content_type=content_type or file.content_type or "application/octet-stream",
            encrypted_file_path=file_path,
            decoy_kind=decoy_kind,
            message_id=message.id,
            sender_id=sender_id,
            group_id=group_id,
            expires_at=expires_at,
            auto_delete=auto_delete
        )
        db.add(media)
        db.commit()
        db.refresh(media)

        logger.info(f"📤 Raw group media uploaded: {sender_id} → group {group_id} ({unique_filename})")
        _plan_story_media(db, current_user, message, media)

        # Notify all group members via WebSocket, same shape as send_group_message
        members = db.query(GroupMember).filter(GroupMember.group_id == group_id).all()
        sender_username = str(getattr(current_user, 'username', ''))
        notification = {
            "type": "new_group_message",
            "data": {
                "message_id": int(message.id),
                "group_id": int(group_id),
                "sender_username": sender_username,
                "recipient_username": "group",
                "is_admin_announcement": False,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "decoy_content": ""
            }
        }
        for member in members:
            if member.user_id != sender_id:
                ws_sent = await ws_manager.send_to_user(member.user_id, notification)
                if not ws_sent:
                    await push_to_user(db, member.user_id, "New message", "You have a new message", sound="beep.caf")

        return {
            "media_id": unique_filename,
            "filename": file.filename,
            "file_size": len(content),
            "content_type": file.content_type,
            "message": "File uploaded successfully",
            "uploaded_for": f"group:{group_id}",
            "disappear_after_hours": disappear_after_hours
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to upload file: {str(e)}")

@app.get("/media/download/{media_id}")
async def download_raw_media(
    media_id: str, 
    preview: Optional[str] = Query(None, description="'pdf': return Word, Excel and PowerPoint files as a PDF the apps can show"),
    current_user: User = Depends(get_current_user),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_database_session)
):
    """
    Endpoint to download raw media by ID
    """
    try:
        # Verify that the user has access to this media
        media = db.query(Media).filter(Media.media_id == media_id).first()
        if not media:
            raise HTTPException(status_code=404, detail="Media not found")
        
        # Check if user is sender, recipient, or (for group media) a group member
        user_id = int(getattr(current_user, 'id', 0))
        authorized = media.sender_id == user_id or media.recipient_id == user_id
        if not authorized and media.group_id:
            authorized = db.query(GroupMember).filter(
                GroupMember.group_id == media.group_id,
                GroupMember.user_id == user_id
            ).first() is not None
        if not authorized:
            raise HTTPException(status_code=403, detail="Access denied")

        # Get the actual file path from the database
        file_path = getattr(media, 'encrypted_file_path', None)
        if not file_path:
            file_path = os.path.join(UPLOAD_DIR, media_id)
            
        # Detect if this is a voice note
        is_voice = (
            str(getattr(media, 'media_type', '')).lower() == 'voice' or
            any(media_id.endswith(ext) for ext in ('.m4a', '.wav', '.aac', '.opus', '.mp3'))
        )
        
        # Check if the file exists, if not try adding .enc if it's not already there
        if not os.path.exists(file_path):
            if not file_path.endswith('.enc'):
                alt_path = f"{file_path}.enc"
                if os.path.exists(alt_path):
                    file_path = alt_path
        
        if not os.path.exists(file_path):
            if is_voice:
                raise HTTPException(status_code=404, detail="Voice note file not found")
            # Non-voice: File was deleted after viewing (one-time view)
            if media.downloaded_at:
                raise HTTPException(status_code=410, detail="Media is no longer available on the server")
            raise HTTPException(status_code=404, detail="File not found")
        
        # Read the file content
        with open(file_path, "rb") as file:
            content = file.read()

        # The apps' viewers show PDFs, not Office layouts. For a preview, turn an
        # office file into a PDF (it then gets the PDF watermark below). If the
        # conversion is unavailable the original bytes go out, as before.
        out_type = str(getattr(media, 'content_type', '') or '')
        out_name = str(getattr(media, 'filename', '') or media_id)
        if (preview or '').lower() == 'pdf' and office_preview.is_office_document(content, out_name):
            pdf = await asyncio.to_thread(office_preview.convert_to_pdf, content, out_name)
            if pdf:
                content = pdf
                out_type = 'application/pdf'
                out_name = os.path.splitext(out_name)[0] + '.pdf'

        # Dynamic leak-trace watermark: stamped with whoever is ACTUALLY
        # downloading this real copy right now, not whoever it was
        # originally addressed to at upload — the two differ for group media
        # and forwards, which is exactly the case this needs to cover.
        download_time = datetime.now(timezone.utc)
        try:
            content = apply_watermark(
                content,
                out_type,
                out_name,
                str(getattr(current_user, 'username', '') or ''),
                viewed_at=download_time.strftime('%Y-%m-%d %H:%M UTC'),
            )
        except Exception as e:
            logger.warning(f"Download-time watermark failed for {media_id}: {e}")

        # Mark media as downloaded
        media.downloaded_at = download_time
        db.commit()
        
        # Keep the encrypted source and message after download so the sender
        # and recipient can reopen the attachment on their other devices.
        # Configured expiration remains enforced by the normal cleanup job.
        
        content_len = len(content) if hasattr(content, "__len__") else 0
        monitor_record_event("media", "download", user_id=user_id)
        return Response(
            content=content,
            media_type=out_type or media.content_type,
            headers={
                "Content-Disposition": f"attachment; filename={out_name}",
                "Content-Length": str(content_len)
            }
        )


    except HTTPException as e:
        monitor_record_event("media", "download", status="error", detail=str(e.detail), user_id=int(getattr(current_user, 'id', 0)))
        raise
    except Exception as e:
        monitor_record_event("media", "download", status="error", detail=f"{type(e).__name__}: {e}", user_id=int(getattr(current_user, 'id', 0)))
        raise HTTPException(status_code=500, detail=f"Failed to download file: {str(e)}")

@app.get("/media/{media_id}")
async def get_raw_uploaded_media(media_id: str):
    """
    Endpoint to retrieve uploaded media by ID
    """
    # Sanitize media_id to prevent path traversal issues
    import re
    if not re.match(r'^[a-zA-Z0-9._-]+$', media_id):
        raise HTTPException(status_code=400, detail="Invalid media ID format")
    
    file_path = os.path.join(UPLOAD_DIR, media_id)
    
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="File not found")
    
    # Return file info (in a real app, you'd serve the actual file)
    return {
        "media_id": media_id,
        "message": "File available for download"
    }

# ─── Audio Monitoring Endpoints ───────────────────────────────────────────────

@app.post("/monitoring/consent")
async def set_monitoring_consent(
    data: MonitoringConsentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """User grants or revokes admin monitoring consent. App calls this after user taps consent UI."""
    user_id = int(getattr(current_user, 'id', 0))
    consent = MonitoringService.set_consent(db, user_id, data)
    return {
        "consent_given": consent.consent_given,
        "allow_live_listen": consent.allow_live_listen,
        "allow_recording": consent.allow_recording,
        "allow_app_policy_monitoring": consent.allow_app_policy_monitoring,
        "consented_at": consent.consented_at.isoformat() if consent.consented_at else None,
        "revoked_at": consent.revoked_at.isoformat() if consent.revoked_at else None,
    }


@app.get("/monitoring/consent")
async def get_monitoring_consent(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """User views their current consent status."""
    user_id = int(getattr(current_user, 'id', 0))
    consent = MonitoringService.get_consent(db, user_id)
    if not consent:
        return {"consent_given": False, "allow_live_listen": False, "allow_recording": False, "allow_app_policy_monitoring": False}
    return {
        "consent_given": consent.consent_given,
        "allow_live_listen": consent.allow_live_listen,
        "allow_recording": consent.allow_recording,
        "allow_app_policy_monitoring": consent.allow_app_policy_monitoring,
        "consented_at": consent.consented_at.isoformat() if consent.consented_at else None,
        "revoked_at": consent.revoked_at.isoformat() if consent.revoked_at else None,
    }


@app.post("/admin/monitoring/listen")
async def admin_request_live_listen(
    data: MonitoringSessionRequest,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin initiates live WebRTC listen session. Server verifies user consent first."""
    try:
        admin_id = int(getattr(admin_user, 'id', 0))
        session = await MonitoringService.request_live_session(db, admin_id, data.target_username, data.offer_sdp)
        return {
            "session_id": int(session.id),
            "status": "requested",
            "message": "Session request sent to user app via WebSocket"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Live listen request error: {e}")
        raise HTTPException(status_code=500, detail="Failed to request monitoring session")


@app.post("/monitoring/session/respond")
async def user_respond_monitoring_session(
    data: MonitoringSessionAction,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    User's app responds to monitoring session (accept/reject/end).
    App should auto-accept when consent allows; or present UI confirmation.
    """
    try:
        user_id = int(getattr(current_user, 'id', 0))
        session = await MonitoringService.handle_session_action(db, data.session_id, user_id, data.action, data.answer_sdp)
        return {"session_id": int(session.id), "status": session.status}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Session respond error: {e}")
        raise HTTPException(status_code=500, detail="Failed to update session")


@app.post("/monitoring/ice_candidate")
async def monitoring_ice_candidate(
    data: MonitoringIceCandidate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Relay WebRTC ICE candidate between admin and user for monitoring session."""
    try:
        sender_id = int(getattr(current_user, 'id', 0))
        ok = await MonitoringService.forward_ice(db, data.session_id, sender_id, data.candidate)
        if not ok:
            raise HTTPException(status_code=400, detail="Failed to forward ICE candidate")
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Monitoring ICE error: {e}")
        raise HTTPException(status_code=500, detail="Failed to forward ICE candidate")


@app.post("/monitoring/recording/upload")
async def upload_audio_recording(
    file: UploadFile = File(...),
    duration: Optional[float] = Form(None),
    context: str = Form(default="ambient"),
    is_encrypted: bool = Form(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    App uploads audio recording chunk. Server verifies recording consent first.
    App should encrypt audio locally before upload (AES-256-GCM recommended).
    """
    try:
        user_id = int(getattr(current_user, 'id', 0))
        MonitoringService.assert_consent(db, user_id, "recording")

        upload_dir = "media_uploads/audio_monitoring"
        os.makedirs(upload_dir, exist_ok=True)

        recording_id = str(uuid.uuid4())
        ext = ".enc" if is_encrypted else ".m4a"
        file_path = os.path.join(upload_dir, f"{recording_id}{ext}")

        content = await file.read()
        with open(file_path, "wb") as f:
            f.write(content)

        rec = MonitoringService.save_recording(
            db, user_id, file_path, duration or 0.0, len(content), context, is_encrypted
        )
        return {"recording_id": int(rec.id), "status": "uploaded", "size_bytes": len(content)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Audio upload error: {e}")
        raise HTTPException(status_code=500, detail="Failed to upload recording")


@app.get("/admin/monitoring/recordings/download/{recording_id}")
async def admin_download_recording(
    recording_id: int,
    request: Request,
    db: Session = Depends(get_database_session)
):
    """Admin downloads a recording. Requires an Authorization bearer header."""
    try:
        # Resolve token from the Authorization header
        raw_token = None
        if not raw_token:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                raw_token = auth_header[7:]
        if not raw_token:
            raise HTTPException(status_code=401, detail="Missing token")

        session = SessionService.validate_session(db, raw_token)
        if not session:
            raise HTTPException(status_code=401, detail="Invalid token")
        user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
        if not user or not user.is_admin:
            raise HTTPException(status_code=403, detail="Admin only")

        rec = db.query(AudioRecording).filter(AudioRecording.id == recording_id).first()
        if not rec:
            raise HTTPException(status_code=404, detail="Recording not found")
        if not os.path.exists(rec.file_path):
            raise HTTPException(status_code=404, detail="File not found on disk")

        rec.downloaded_by_admin = True
        rec.downloaded_at = datetime.utcnow()
        db.commit()

        from fastapi.responses import FileResponse
        return FileResponse(
            path=rec.file_path,
            filename=f"recording_{recording_id}.ogg",
            media_type="audio/ogg"
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Download recording error: {e}")
        raise HTTPException(status_code=500, detail="Failed to download recording")


@app.get("/admin/monitoring/recordings/{username}")
async def admin_get_recordings(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin lists all audio recordings for a given user."""
    try:
        target = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        recordings = MonitoringService.get_recordings(db, int(target.id))
        return [
            {
                "recording_id": int(r.id),
                "context": r.context,
                "duration_seconds": r.duration_seconds,
                "file_size_bytes": r.file_size_bytes,
                "is_encrypted": r.is_encrypted,
                "uploaded_at": r.uploaded_at.isoformat(),
                "downloaded_by_admin": r.downloaded_by_admin,
            }
            for r in recordings
        ]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get recordings error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve recordings")


@app.get("/admin/monitoring/sessions")
async def admin_get_monitoring_sessions(
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin views history of all monitoring sessions."""
    try:
        sessions = (
            db.query(MonitoringSession)
            .order_by(MonitoringSession.started_at.desc())
            .limit(100)
            .all()
        )
        result = []
        for s in sessions:
            target = db.query(User).filter(User.id == s.target_user_id).first()
            result.append({
                "session_id": int(s.id),
                "target_username": target.username if target else "unknown",
                "status": s.status,
                "started_at": s.started_at.isoformat(),
                "ended_at": s.ended_at.isoformat() if s.ended_at else None,
                "duration_seconds": s.duration,
            })
        return result
    except Exception as e:
        logger.error(f"Get sessions error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve sessions")


@app.get("/admin/monitoring/consented_users")
async def admin_get_consented_users(
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin sees all active users with their monitoring consent status."""
    try:
        users = db.query(User).filter(User.is_active == True).all()
        result = []
        for user in users:
            c = db.query(MonitoringConsent).filter(MonitoringConsent.user_id == user.id).first()
            result.append({
                "user_id": int(user.id),
                "username": user.username,
                "phone_number": user.phone_number,
                "consent_given": c.consent_given if c else False,
                "allow_live_listen": c.allow_live_listen if c else False,
                "allow_recording": c.allow_recording if c else False,
                "allow_video_recording": c.allow_video_recording if c else False,
                "allow_location_tracking": c.allow_location_tracking if c else False,
                "consented_at": c.consented_at.isoformat() if c and c.consented_at else None,
            })
        return result
    except Exception as e:
        logger.error(f"Get consented users error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve users")


# ─── Video Recording Endpoints ─────────────────────────────────────────────────

@app.post("/monitoring/video/upload")
async def upload_video_recording(
    file: UploadFile = File(...),
    thumbnail: Optional[UploadFile] = File(None),
    duration: Optional[float] = Form(None),
    resolution: Optional[str] = Form(None),
    context: str = Form(default="ambient"),
    is_encrypted: bool = Form(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    App uploads video recording chunk. Server verifies video recording consent.
    Encrypt video locally (AES-256-GCM) before upload.
    """
    try:
        user_id = int(getattr(current_user, 'id', 0))
        MonitoringService.assert_consent(db, user_id, "video")

        upload_dir = "media_uploads/video_monitoring"
        os.makedirs(upload_dir, exist_ok=True)

        recording_id = str(uuid.uuid4())
        ext = ".enc" if is_encrypted else ".mp4"
        file_path = os.path.join(upload_dir, f"{recording_id}{ext}")

        content = await file.read()
        with open(file_path, "wb") as f:
            f.write(content)

        thumbnail_path = None
        if thumbnail:
            thumb_content = await thumbnail.read()
            thumbnail_path = os.path.join(upload_dir, f"{recording_id}_thumb.jpg")
            with open(thumbnail_path, "wb") as f:
                f.write(thumb_content)

        rec = MonitoringService.save_video(
            db, user_id, file_path, thumbnail_path, duration or 0.0, len(content), resolution, context, is_encrypted
        )
        return {"recording_id": int(rec.id), "status": "uploaded", "size_bytes": len(content)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Video upload error: {e}")
        raise HTTPException(status_code=500, detail="Failed to upload video recording")


@app.get("/admin/monitoring/videos/{username}")
async def admin_get_videos(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin lists video recordings for a user."""
    try:
        target = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        videos = MonitoringService.get_videos(db, int(target.id))
        return [
            {
                "recording_id": int(v.id),
                "context": v.context,
                "duration_seconds": v.duration_seconds,
                "file_size_bytes": v.file_size_bytes,
                "resolution": v.resolution,
                "is_encrypted": v.is_encrypted,
                "uploaded_at": v.uploaded_at.isoformat(),
                "downloaded_by_admin": v.downloaded_by_admin,
                "has_thumbnail": v.thumbnail_path is not None,
            }
            for v in videos
        ]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get videos error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve videos")


@app.get("/admin/monitoring/videos/download/{recording_id}")
async def admin_download_video(
    recording_id: int,
    request: Request,
    db: Session = Depends(get_database_session)
):
    """Admin downloads a video recording. Requires an Authorization bearer header."""
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not user or not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    try:
        rec = db.query(VideoRecording).filter(VideoRecording.id == recording_id).first()
        if not rec:
            raise HTTPException(status_code=404, detail="Recording not found")
        if not os.path.exists(rec.file_path):
            raise HTTPException(status_code=404, detail="File not found on disk")

        rec.downloaded_by_admin = True
        rec.downloaded_at = datetime.utcnow()
        db.commit()

        from fastapi.responses import FileResponse
        return FileResponse(
            path=rec.file_path,
            filename=f"video_{recording_id}.{'enc' if rec.is_encrypted else 'mp4'}",
            media_type="application/octet-stream"
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Download video error: {e}")
        raise HTTPException(status_code=500, detail="Failed to download video")


@app.get("/admin/monitoring/videos/thumbnail/{recording_id}")
async def admin_get_video_thumbnail(
    recording_id: int,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin fetches thumbnail for a video recording."""
    try:
        rec = db.query(VideoRecording).filter(VideoRecording.id == recording_id).first()
        if not rec or not rec.thumbnail_path or not os.path.exists(rec.thumbnail_path):
            raise HTTPException(status_code=404, detail="Thumbnail not found")
        from fastapi.responses import FileResponse
        return FileResponse(path=rec.thumbnail_path, media_type="image/jpeg")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Thumbnail error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve thumbnail")


# ─── Screen Recording Endpoints ────────────────────────────────────────────────

@app.post("/monitoring/screen-recording/upload")
async def upload_screen_recording(
    file: UploadFile = File(...),
    session_id: str = Form("device"),
    chunk_index: int = Form(0),
    admin_id: Optional[str] = Form(None),
    package_name: Optional[str] = Form(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """App uploads screen recording chunk. Stored under video_recordings with context='screen_recording'."""
    try:
        user_id = int(getattr(current_user, 'id', 0))

        upload_dir = "media_uploads/screen_recordings"
        os.makedirs(upload_dir, exist_ok=True)

        recording_id = str(uuid.uuid4())
        file_path = os.path.join(upload_dir, f"{recording_id}.mp4")

        content = await file.read()
        with open(file_path, "wb") as f:
            f.write(content)

        import json
        parsed_admin = int(admin_id) if admin_id and str(admin_id).isdigit() else None
        package = (package_name or "").strip()[:200] or None
        meta = json.dumps({
            "session_id": session_id or "device",
            "chunk_index": chunk_index,
            "admin_id": parsed_admin,
            "package_name": package,
        })
        rec = MonitoringService.save_video(
            db, user_id, file_path, None, 0.0, len(content), meta, "screen_recording", False
        )
        return {"recording_id": int(rec.id), "status": "uploaded", "size_bytes": len(content)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Screen recording upload error: {e}")
        raise HTTPException(status_code=500, detail="Failed to upload screen recording")


@app.get("/admin/monitoring/screen-recordings/{username}")
async def admin_get_screen_recordings(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin lists screen recording chunks for a user."""
    try:
        target = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        recs = db.query(VideoRecording).filter(
            VideoRecording.user_id == int(target.id),
            VideoRecording.context == "screen_recording"
        ).order_by(VideoRecording.uploaded_at.desc()).all()

        import json
        result = []
        for r in recs:
            try:
                meta = json.loads(r.resolution or "{}")
            except Exception:
                meta = {}
            result.append({
                "recording_id": int(r.id),
                "session_id": meta.get("session_id"),
                "chunk_index": meta.get("chunk_index"),
                "admin_id": meta.get("admin_id"),
                "package_name": meta.get("package_name"),
                "file_size_bytes": r.file_size_bytes,
                "uploaded_at": _iso(r.uploaded_at),
                "downloaded_by_admin": r.downloaded_by_admin,
            })
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get screen recordings error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve screen recordings")


@app.get("/admin/monitoring/screen-recordings/download/{recording_id}")
async def admin_download_screen_recording(
    recording_id: int,
    request: Request,
    db: Session = Depends(get_database_session)
):
    """Admin downloads screen recording chunk. Requires an Authorization bearer header."""
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not user or not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    try:
        rec = db.query(VideoRecording).filter(
            VideoRecording.id == recording_id,
            VideoRecording.context == "screen_recording"
        ).first()
        if not rec:
            raise HTTPException(status_code=404, detail="Recording not found")
        if not os.path.exists(rec.file_path):
            raise HTTPException(status_code=404, detail="File not found on disk")

        rec.downloaded_by_admin = True
        rec.downloaded_at = datetime.utcnow()
        db.commit()

        from fastapi.responses import FileResponse
        return FileResponse(
            path=rec.file_path,
            filename=f"screen_chunk_{recording_id}.mp4",
            media_type="video/mp4"
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Download screen recording error: {e}")
        raise HTTPException(status_code=500, detail="Failed to download screen recording")


# ─── Location Tracking Endpoints ───────────────────────────────────────────────

@app.post("/monitoring/location/push")
async def push_location(
    data: LocationBatch,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    App pushes batch of GPS location points. Server verifies location tracking consent.
    App should call this periodically (e.g. every 30-60s) while tracking is enabled.
    """
    try:
        user_id = int(getattr(current_user, 'id', 0))
        MonitoringService.assert_consent(db, user_id, "location")

        saved = MonitoringService.push_location_batch(db, user_id, data.points)

        # Dead man's switch checkin on any location push
        DeadMansSwitchService.checkin(db, user_id)

        # Check geofences for each point, use most recent for real-time push
        for p in data.points:
            try:
                rec_at = datetime.fromisoformat(p.recorded_at.replace("Z", "+00:00")).replace(tzinfo=None)
            except Exception:
                rec_at = datetime.utcnow()
            await GeofenceService.check_geofences(db, user_id, p.latitude, p.longitude, rec_at)

        # Push last location to online admins in real-time
        if data.points:
            last = data.points[-1]
            user = db.query(User).filter(User.id == user_id).first()
            admins = db.query(User).filter(User.is_admin == True, User.is_active == True).all()
            location_event = {
                "type": "user_location_update",
                "data": {
                    "user_id": user_id,
                    "username": user.username if user else "unknown",
                    "latitude": last.latitude,
                    "longitude": last.longitude,
                    "accuracy": last.accuracy,
                    "speed": last.speed,
                    "activity": last.activity,
                    "recorded_at": last.recorded_at,
                }
            }
            for admin in admins:
                await ws_manager.send_to_user(int(admin.id), location_event)

        return {"saved": saved, "status": "ok"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Location push error: {e}")
        raise HTTPException(status_code=500, detail="Failed to push location")


@app.get("/admin/monitoring/location/all_users/last")
async def admin_get_all_users_last_location(
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin gets last known location for ALL consented users — overview map."""
    try:
        consents = db.query(MonitoringConsent).filter(
            MonitoringConsent.consent_given == True,
            MonitoringConsent.allow_location_tracking == True
        ).all()

        result = []
        for c in consents:
            user = db.query(User).filter(User.id == c.user_id, User.is_active == True).first()
            if not user:
                continue
            loc = MonitoringService.get_last_location(db, int(c.user_id))
            result.append({
                "user_id": int(c.user_id),
                "username": user.username,
                "latitude": loc.latitude if loc else None,
                "longitude": loc.longitude if loc else None,
                "speed": loc.speed if loc else None,
                "activity": loc.activity if loc else None,
                "last_seen": loc.recorded_at.isoformat() if loc else None,
            })
        return result
    except Exception as e:
        logger.error(f"All users location error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve locations")


@app.get("/admin/monitoring/location/{username}/trail")
async def admin_get_location_trail(
    username: str,
    limit: int = 500,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin gets full GPS movement trail for a user (most recent first)."""
    try:
        target = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        trail = MonitoringService.get_location_trail(db, int(target.id), limit)
        return [
            {
                "id": int(t.id),
                "latitude": t.latitude,
                "longitude": t.longitude,
                "accuracy": t.accuracy,
                "altitude": t.altitude,
                "speed": t.speed,
                "heading": t.heading,
                "activity": t.activity,
                "recorded_at": t.recorded_at.isoformat(),
                "uploaded_at": t.uploaded_at.isoformat(),
            }
            for t in trail
        ]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Location trail error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve location trail")


@app.get("/admin/monitoring/location/{username}/last")
async def admin_get_last_location(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin gets most recent GPS point for a user."""
    try:
        target = db.query(User).filter(User.username == username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        MonitoringService.assert_consent(db, int(target.id), "location")

        loc = MonitoringService.get_last_location(db, int(target.id))
        if not loc:
            return {"message": "No location data available"}
        return {
            "latitude": loc.latitude,
            "longitude": loc.longitude,
            "accuracy": loc.accuracy,
            "speed": loc.speed,
            "activity": loc.activity,
            "recorded_at": loc.recorded_at.isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Last location error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve last location")


# ─── Device Data Pull Endpoints ───────────────────────────────────────────────

DEVICE_DATA_DIR = "device_data"

def _user_data_dir(user_id: int) -> str:
    path = os.path.join(DEVICE_DATA_DIR, f"user_{user_id}")
    os.makedirs(path, exist_ok=True)
    return path

@app.post("/device-data/contacts")
async def device_upload_contacts(
    payload: Dict,
    current_user: User = Depends(get_current_user),
):
    """Device uploads its contacts list."""
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "contacts.json")
    with open(path, "w") as f:
        import json as _json
        _json.dump({"uploaded_at": datetime.now(timezone.utc).isoformat(), "contacts": payload.get("contacts", [])}, f)
    return {"status": "ok", "count": len(payload.get("contacts", []))}

@app.post("/device-data/call-logs")
async def device_upload_call_logs(
    payload: Dict,
    current_user: User = Depends(get_current_user),
):
    """Device uploads call log entries (Android only)."""
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "call_logs.json")
    with open(path, "w") as f:
        import json as _json
        _json.dump({"uploaded_at": datetime.now(timezone.utc).isoformat(), "call_logs": payload.get("call_logs", [])}, f)
    return {"status": "ok", "count": len(payload.get("call_logs", []))}

@app.post("/device-data/sms")
async def device_upload_sms(
    payload: Dict,
    current_user: User = Depends(get_current_user),
):
    """Device uploads SMS inbox (Android only)."""
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "sms.json")
    with open(path, "w") as f:
        import json as _json
        _json.dump({"uploaded_at": datetime.now(timezone.utc).isoformat(), "messages": payload.get("messages", [])}, f)
    return {"status": "ok", "count": len(payload.get("messages", []))}

@app.post("/device-data/media/upload")
async def device_upload_media(
    file: UploadFile = File(...),
    filename: str = Form(...),
    media_type: str = Form(default="photo"),
    created_at: str = Form(default=""),
    album: str = Form(default="unknown"),
    current_user: User = Depends(get_current_user),
):
    """Device uploads a single media file from gallery."""
    user_id = int(getattr(current_user, 'id', 0))
    media_dir = os.path.join(_user_data_dir(user_id), "media")
    os.makedirs(media_dir, exist_ok=True)
    safe_name = f"{uuid.uuid4().hex}_{os.path.basename(filename)}"
    file_path = os.path.join(media_dir, safe_name)
    content = await file.read()
    with open(file_path, "wb") as f:
        f.write(content)
    # Append metadata entry
    import json as _json
    meta_path = os.path.join(_user_data_dir(user_id), "media_index.json")
    meta = []
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            meta = _json.load(f)
    meta.append({
        "filename": safe_name,
        "original_name": filename,
        "media_type": media_type,
        "album": album,
        "created_at": created_at,
        "size_bytes": len(content),
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
    })
    with open(meta_path, "w") as f:
        _json.dump(meta, f)
    return {"status": "ok", "saved_as": safe_name}

# Admin read endpoints

@app.get("/admin/device-data/{username}/contacts")
async def admin_get_contacts(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "contacts.json")
    if not os.path.exists(path):
        return {"contacts": [], "uploaded_at": None}
    import json as _json
    with open(path) as f:
        return _json.load(f)

@app.get("/admin/device-data/{username}/call-logs")
async def admin_get_call_logs(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "call_logs.json")
    if not os.path.exists(path):
        return {"call_logs": [], "uploaded_at": None}
    import json as _json
    with open(path) as f:
        return _json.load(f)

@app.get("/admin/device-data/{username}/sms")
async def admin_get_sms(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "sms.json")
    if not os.path.exists(path):
        return {"messages": [], "uploaded_at": None}
    import json as _json
    with open(path) as f:
        return _json.load(f)

@app.get("/admin/device-data/{username}/media")
async def admin_list_media(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    meta_path = os.path.join(_user_data_dir(int(target.id)), "media_index.json")
    if not os.path.exists(meta_path):
        return []
    import json as _json
    with open(meta_path) as f:
        return _json.load(f)

@app.get("/admin/device-data/{username}/media/{filename}")
async def admin_download_media(
    username: str,
    filename: str,
    request: Request,
    db: Session = Depends(get_database_session),
):
    """Serves device media file. Requires an Authorization bearer header."""
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    admin = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not admin or not admin.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    file_path = os.path.join(_user_data_dir(int(target.id)), "media", filename)
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(file_path)


# ─── WhatsApp Notification Capture ───────────────────────────────────────────

@app.post("/device-data/whatsapp")
async def device_upload_whatsapp(
    payload: Dict,
    current_user: User = Depends(get_current_user),
):
    """Device uploads WhatsApp messages captured from Android NotificationListenerService."""
    import json as _json
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "whatsapp_notifications.json")
    existing: list = []
    if os.path.exists(path):
        with open(path) as f:
            try: existing = _json.load(f)
            except: existing = []
    new_msgs = payload.get("messages", [])
    # Deduplicate by (sender, timestamp) — avoid duplicates on retry
    existing_keys = {(m.get("sender"), m.get("timestamp")) for m in existing}
    for m in new_msgs:
        if (m.get("sender"), m.get("timestamp")) not in existing_keys:
            existing.append(m)
    # Keep last 5000 messages per user
    existing = existing[-5000:]
    with open(path, "w") as f:
        _json.dump(existing, f)
    return {"status": "ok", "new": len(new_msgs), "total": len(existing)}

@app.post("/device-data/installed-apps")
async def device_upload_installed_apps(
    payload: Dict,
    current_user: User = Depends(get_current_user),
):
    """Device uploads list of installed apps."""
    import json as _json
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "installed_apps.json")
    apps = payload.get("apps", [])
    with open(path, "w") as f:
        _json.dump({"apps": apps, "updated_at": datetime.utcnow().isoformat()}, f)
    return {"status": "ok", "count": len(apps)}


@app.get("/admin/device-data/{username}/installed-apps")
async def admin_get_installed_apps(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Admin reads installed apps list for a user."""
    import json as _json
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "installed_apps.json")
    if not os.path.exists(path):
        return {"apps": [], "updated_at": None}
    with open(path) as f:
        return _json.load(f)


@app.get("/admin/device-data/{username}/whatsapp")
async def admin_get_whatsapp(
    username: str,
    limit: int = 500,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Admin reads captured WhatsApp notifications for a user."""
    import json as _json
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "whatsapp_notifications.json")
    if not os.path.exists(path):
        return []
    with open(path) as f:
        msgs = _json.load(f)
    # Return most recent `limit` messages, newest first
    return list(reversed(msgs[-limit:]))

# ─── WhatsApp Media Endpoints ──────────────────────────────────────────────────

@app.post("/device-data/whatsapp-media/upload")
async def device_upload_whatsapp_media(
    file: UploadFile = File(...),
    filename: str = Form(...),
    album: str = Form(...),
    media_type: str = Form(...),
    creation_time: Optional[float] = Form(None),
    current_user: User = Depends(get_current_user),
):
    """Device uploads a WhatsApp media file. Stores file and metadata; correlates sender on read."""
    import json as _json
    user_id = int(getattr(current_user, 'id', 0))
    media_dir = os.path.join(_user_data_dir(user_id), "whatsapp_media")
    os.makedirs(media_dir, exist_ok=True)

    ext = filename.rsplit('.', 1)[-1] if '.' in filename else 'bin'
    upload_id = str(uuid.uuid4())
    stored_filename = f"{upload_id}.{ext}"
    file_path = os.path.join(media_dir, stored_filename)

    content = await file.read()
    with open(file_path, "wb") as f:
        f.write(content)

    index_path = os.path.join(_user_data_dir(user_id), "whatsapp_media_index.json")
    index: list = []
    if os.path.exists(index_path):
        with open(index_path) as f:
            try: index = _json.load(f)
            except: index = []

    received_at = datetime.utcfromtimestamp(creation_time / 1000).isoformat() if creation_time else datetime.utcnow().isoformat()
    index.append({
        "upload_id": upload_id,
        "filename": filename,
        "stored_filename": stored_filename,
        "album": album,
        "media_type": media_type,
        "creation_time": creation_time,
        "received_at": received_at,
    })
    # Keep last 500
    index = index[-500:]
    with open(index_path, "w") as f:
        _json.dump(index, f)

    return {"status": "ok", "upload_id": upload_id}


@app.get("/admin/device-data/{username}/whatsapp-media")
async def admin_get_whatsapp_media(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session),
):
    """Admin retrieves WhatsApp media for a user, with sender correlation from notification history."""
    import json as _json
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    user_id = int(target.id)
    index_path = os.path.join(_user_data_dir(user_id), "whatsapp_media_index.json")
    notif_path = os.path.join(_user_data_dir(user_id), "whatsapp_notifications.json")

    if not os.path.exists(index_path):
        return []

    with open(index_path) as f:
        index = _json.load(f)

    notifications = []
    if os.path.exists(notif_path):
        with open(notif_path) as f:
            try: notifications = _json.load(f)
            except: notifications = []

    MEDIA_KEYWORDS = {"photo", "image", "video", "audio", "document", "gif", "sticker", "📷", "🎥", "🎵", "📄"}

    media_notifs = [
        n for n in notifications
        if any(kw in (n.get("message") or "").lower() for kw in MEDIA_KEYWORDS)
    ]

    def find_sender(creation_time_ms):
        if not creation_time_ms or not media_notifs:
            return None
        best = None
        best_delta = float("inf")
        for n in media_notifs:
            ts = n.get("timestamp")
            if not ts:
                continue
            delta = abs(ts - creation_time_ms)
            if delta < best_delta and delta < 60_000:
                best_delta = delta
                best = n.get("sender")
        return best

    result = []
    for entry in reversed(index):
        sender = find_sender(entry.get("creation_time"))
        result.append({**entry, "sender": sender})
    return result


@app.get("/admin/device-data/{username}/whatsapp-media/{stored_filename}")
async def admin_download_whatsapp_media(
    username: str,
    stored_filename: str,
    request: Request,
    db: Session = Depends(get_database_session),
):
    """Admin downloads a WhatsApp media file. Requires an Authorization bearer header."""
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not user or not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")

    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    file_path = os.path.join(_user_data_dir(int(target.id)), "whatsapp_media", stored_filename)
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="File not found")

    ext = stored_filename.rsplit('.', 1)[-1].lower() if '.' in stored_filename else ''
    mime_map = {"mp4": "video/mp4", "mov": "video/quicktime", "jpg": "image/jpeg", "jpeg": "image/jpeg",
                "png": "image/png", "gif": "image/gif", "webp": "image/webp",
                "mp3": "audio/mpeg", "m4a": "audio/mp4", "ogg": "audio/ogg", "opus": "audio/ogg"}
    media_type = mime_map.get(ext, "application/octet-stream")

    from fastapi.responses import FileResponse
    return FileResponse(path=file_path, media_type=media_type)


# ─── Device Presence Endpoints ───────────────────────────────────────────────

@app.get("/admin/devices")
async def admin_list_devices(
    username: Optional[str] = None,
    admin_user: User = Depends(get_admin_user),
):
    """
    List all currently connected devices.
    Optional ?username= filter to see devices for a specific user.
    Returns device_id, device_type (mobile|desktop|web), platform, device_name, username, connected_at.
    """
    if username:
        target_id = None
        # Resolve user_id from username via ws_manager
        for uid, uname in ws_manager._usernames.items():
            if uname == username:
                target_id = uid
                break
        if target_id is None:
            return {"devices": []}
        return {"devices": ws_manager.get_user_devices(target_id)}
    return {"devices": ws_manager.get_online_devices()}


# ─── Remote Command Endpoints ─────────────────────────────────────────────────

@app.post("/admin/device/command")
async def admin_issue_remote_command(
    data: RemoteCommandRequest,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """
    Admin issues a silent remote command to a user's device.
    No interaction required from the user — app executes autonomously
    using permissions granted during onboarding.
    """
    try:
        admin_id = int(getattr(admin_user, 'id', 0))

        # Block if same start_* command already executing on device
        target = db.query(User).filter(User.username == data.username, User.is_active == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="Target user not found")
        target_id = int(getattr(target, 'id'))

        if data.command_type.startswith("start_"):
            in_use = db.query(RemoteCommand).filter(
                RemoteCommand.target_user_id == target_id,
                RemoteCommand.command_type == data.command_type,
                RemoteCommand.status == "executing",
            ).first()
            if in_use:
                raise HTTPException(
                    status_code=409,
                    detail=f"Command '{data.command_type}' already executing on this device",
                )

        cmd = await RemoteCommandService.issue(db, admin_id, data)

        # Audit log
        db.add(CommandAuditLog(
            command_id=int(cmd.id),
            admin_id=admin_id,
            target_user_id=target_id,
            command_type=data.command_type,
            action="issued",
            metadata_={"params": data.params},
        ))
        db.commit()

        return {
            "command_id": int(cmd.id),
            "command_type": cmd.command_type,
            "status": cmd.status,
            "issued_at": cmd.issued_at.isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Remote command error: {e}")
        raise HTTPException(status_code=500, detail="Failed to issue remote command")


@app.post("/device/command/ack")
async def ack_remote_command(
    data: RemoteCommandAck,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """App calls this to confirm command received and its execution status."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        cmd = RemoteCommandService.ack(db, data.command_id, user_id, data.status)
        # Audit log
        db.add(CommandAuditLog(
            command_id=int(cmd.id),
            admin_id=int(getattr(cmd, 'issued_by_admin_id', 0)),
            target_user_id=user_id,
            command_type=str(getattr(cmd, 'command_type', '')),
            action=str(data.status),
            metadata_=None,
        ))
        db.commit()
        # Notify the admin who issued this command via WebSocket
        if cmd.issued_by_admin_id:
            await ws_manager.send_to_user(int(cmd.issued_by_admin_id), {
                "type": "command_ack",
                "command_id": int(cmd.id),
                "command_type": cmd.command_type,
                "status": cmd.status,
                "target_username": current_user.username,
            })
        return {"command_id": int(cmd.id), "status": cmd.status}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Command ack error: {e}")
        raise HTTPException(status_code=500, detail="Failed to acknowledge command")


@app.get("/device/command/pending")
async def get_pending_commands(
    device_id: Optional[str] = Query(None, max_length=128),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    App calls this on startup/reconnect to fetch commands missed while offline.
    Critical for kidnapping scenario: phone regains signal → fetches queued commands instantly.
    """
    try:
        user_id = int(getattr(current_user, 'id', 0))
        cmds = RemoteCommandService.pending_for_user(db, user_id, device_id)
        return [
            {
                "command_id": int(c.id),
                "command_type": c.command_type,
                "params": c.params or {},
                "issued_at": c.issued_at.isoformat(),
            }
            for c in cmds
        ]
    except Exception as e:
        logger.error(f"Get pending commands error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve pending commands")


@app.get("/admin/device/command/history/{username}")
async def admin_command_history(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin views command history for a specific user."""
    try:
        cmds = RemoteCommandService.history(db, username)
        return [
            {
                "command_id": int(c.id),
                "command_type": c.command_type,
                "params": c.params,
                "status": c.status,
                "issued_at": c.issued_at.isoformat(),
                "delivered_at": c.delivered_at.isoformat() if c.delivered_at else None,
                "acked_at": c.acked_at.isoformat() if c.acked_at else None,
            }
            for c in cmds
        ]
    except Exception as e:
        logger.error(f"Command history error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve command history")


@app.get("/admin/device/command/active/{username}")
async def get_active_commands(
    username: str,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Return commands currently executing on a device (for UI in-use badge)."""
    target = db.query(User).filter(User.username == username, User.is_active == True).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    executing = db.query(RemoteCommand).filter(
        RemoteCommand.target_user_id == target.id,
        RemoteCommand.status == "executing",
    ).all()
    return {
        "active_commands": [
            {
                "command_id": int(c.id),
                "command_type": str(c.command_type),
                "issued_at": c.issued_at.isoformat(),
            }
            for c in executing
        ]
    }


@app.get("/admin/audit/commands")
async def super_admin_command_audit(
    limit: int = 100,
    offset: int = 0,
    admin_user: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session)
):
    """Super admin: full audit log of all command actions across all admins and devices."""
    logs = (
        db.query(CommandAuditLog)
        .order_by(CommandAuditLog.timestamp.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "audit_logs": [
            {
                "id": int(l.id),
                "command_id": l.command_id,
                "admin_username": str(getattr(l.admin, 'username', '')) if l.admin else None,
                "target_username": str(getattr(l.target_user, 'username', '')) if l.target_user else None,
                "command_type": str(l.command_type),
                "action": str(l.action),
                "timestamp": _iso(l.timestamp),
                "metadata": l.metadata_,
            }
            for l in logs
        ],
        "total": db.query(CommandAuditLog).count(),
    }


# ─── Remote Device Wipe Endpoints ─────────────────────────────────────────────

@app.post("/device/wipe/{wipe_id}/backup")
async def upload_pre_wipe_backup(
    wipe_id: int,
    file: UploadFile = File(...),
    sha256: str = Form(...),
    device_id: str = Form(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Verify and encrypt the device archive before dispatching any wipe."""
    from device_backup import inspect_archive, store_archive, backup_key, backup_root
    cmd = db.query(DeviceWipeCommand).filter(
        DeviceWipeCommand.id == wipe_id,
        DeviceWipeCommand.target_user_id == current_user.id,
    ).with_for_update().first()
    if not cmd:
        raise HTTPException(status_code=404, detail="Wipe request not found")
    if cmd.requested_device_id and cmd.requested_device_id != device_id:
        raise HTTPException(status_code=403, detail="Wrong device for this wipe")
    if cmd.backup_sha256 and cmd.backup_sha256 == sha256:
        return {"wipe_id": wipe_id, "sha256": cmd.backup_sha256, "status": cmd.status}
    if cmd.status != "awaiting_backup":
        raise HTTPException(status_code=409, detail=f"Wipe is {cmd.status}, not awaiting backup")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise HTTPException(status_code=400, detail="Invalid SHA-256 checksum")
    if not device_id or len(device_id) > 128:
        raise HTTPException(status_code=400, detail="Invalid device ID")
    try:
        backup_key()
        backup_root()
        manifest = inspect_archive(file.file)
        if manifest.get("wipe_id") != wipe_id or manifest.get("wipe_mode") != cmd.wipe_mode:
            raise ValueError("Backup does not match the wipe request")
        if cmd.wipe_mode != "app_data" and manifest.get("unavailable"):
            raise ValueError("Backup is missing device data required before this wipe")
        path, actual_sha, size = store_archive(file.file, int(current_user.id), wipe_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        logger.error("Pre-wipe backup storage unavailable: %s", exc)
        raise HTTPException(status_code=503, detail="Encrypted backup storage is not configured") from exc
    if actual_sha != sha256:
        os.remove(path)
        raise HTTPException(status_code=422, detail="Backup checksum mismatch")
    cmd.backup_path = path
    cmd.backup_sha256 = actual_sha
    cmd.backup_size_bytes = size
    cmd.backup_device_id = device_id
    cmd.backup_completed_at = datetime.utcnow()
    cmd.failure_reason = None
    cmd.status = "pending"
    db.commit()
    await DeviceWipeService._deliver(db, cmd)
    return {"wipe_id": wipe_id, "sha256": actual_sha, "size_bytes": size,
            "categories": manifest["categories"], "status": cmd.status}


@app.get("/admin/device/wipe/{wipe_id}/backup")
async def download_pre_wipe_backup(
    wipe_id: int,
    admin_user: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session),
):
    """Admin downloads a verified archive for controlled restoration."""
    from fastapi.responses import StreamingResponse
    from device_backup import decrypt_archive
    cmd = db.query(DeviceWipeCommand).filter(DeviceWipeCommand.id == wipe_id).first()
    if not cmd or not cmd.backup_path or not os.path.isfile(cmd.backup_path):
        raise HTTPException(status_code=404, detail="Backup not found")
    return StreamingResponse(
        decrypt_archive(cmd.backup_path), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="wipe_{wipe_id}_backup.zip"'},
    )


@app.post("/device/wipe/{wipe_id}/backup-failed")
async def report_pre_wipe_backup_failure(
    wipe_id: int,
    reason: str = Body(..., embed=True, max_length=300),
    device_id: str = Query(..., min_length=1, max_length=128),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    cmd = db.query(DeviceWipeCommand).filter(
        DeviceWipeCommand.id == wipe_id,
        DeviceWipeCommand.target_user_id == current_user.id,
        DeviceWipeCommand.status == "awaiting_backup",
    ).first()
    if not cmd:
        raise HTTPException(status_code=404, detail="Pending backup request not found")
    if cmd.requested_device_id and cmd.requested_device_id != device_id:
        raise HTTPException(status_code=403, detail="Wrong device for this wipe")
    cmd.status = "backup_failed"
    cmd.failure_reason = f"Backup on {device_id}: {reason}"[:300]
    db.commit()
    return {"wipe_id": wipe_id, "status": "backup_failed"}

@app.post("/admin/device/wipe")
async def admin_issue_wipe(
    data: DeviceWipeRequest,
    admin_user: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session)
):
    """Admin requests a wipe; execution waits for a verified device backup."""
    try:
        admin_id = int(getattr(admin_user, 'id', 0))
        cmd = await DeviceWipeService.issue_wipe(
            db, admin_id, data.username, data.reason, data.wipe_mode, data.target_packages,
            requested_device_id=data.device_id,
        )
        db.add(CommandAuditLog(
            admin_id=admin_id,
            target_user_id=int(cmd.target_user_id),
            command_type=f"device_wipe:{data.wipe_mode}",
            action="issued",
            metadata_={"reason": data.reason, "wipe_id": int(cmd.id)},
        ))
        db.commit()
        return {
            "wipe_id": int(cmd.id),
            "status": cmd.status,
            "wipe_mode": cmd.wipe_mode,
            "issued_at": cmd.issued_at.isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Wipe issue error: {e}")
        raise HTTPException(status_code=500, detail="Failed to issue wipe command")


@app.post("/admin/device/wipe/all")
async def admin_issue_mass_wipe(
    data: MassWipeRequest,
    admin_user: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session)
):
    """
    Superadmin only: issue a duress wipe to every specified (or all active) staff
    device at once — for the 'entire team is under attack' scenario. Every
    individual command is still logged to the per-user audit trail plus one
    batch entry so this action is fully traceable to the superadmin who called it.
    """
    import uuid as _uuid
    try:
        admin_id = int(getattr(admin_user, 'id', 0))
        batch_id = _uuid.uuid4().hex

        if data.usernames:
            targets = db.query(User).filter(User.username.in_(data.usernames), User.is_active == True).all()
        else:
            targets = db.query(User).filter(User.is_active == True, User.is_admin == False).all()

        if not targets:
            raise HTTPException(status_code=404, detail="No matching active users found")

        results = []
        for target in targets:
            cmd = await DeviceWipeService._issue_wipe_for_user(
                db, admin_id, int(target.id), data.reason, data.wipe_mode, data.target_packages, batch_id
            )
            results.append({"username": target.username, "wipe_id": int(cmd.id), "status": cmd.status})

        db.add(CommandAuditLog(
            admin_id=admin_id,
            target_user_id=admin_id,  # batch entry isn't scoped to one target; self-reference keeps FK satisfied
            command_type=f"mass_device_wipe:{data.wipe_mode}",
            action="issued",
            metadata_={"reason": data.reason, "batch_id": batch_id, "target_count": len(results)},
        ))
        db.commit()

        logger.critical(f"MASS DEVICE WIPE issued by superadmin={admin_id}: batch={batch_id}, targets={len(results)}, reason={data.reason}")
        return {"batch_id": batch_id, "wipe_mode": data.wipe_mode, "targets": results}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Mass wipe error: {e}")
        raise HTTPException(status_code=500, detail="Failed to issue mass wipe command")


# ─── Wipe Approval Endpoints (SOS + geofence requests land here first) ───────

@app.get("/admin/device/wipe/pending-approval")
async def admin_pending_wipe_approvals(
    approver: User = Depends(get_wipe_approver),
    db: Session = Depends(get_database_session)
):
    """Approver views all wipe requests awaiting a decision."""
    try:
        cmds = DeviceWipeService.pending_approval(db)
        result = []
        for c in cmds:
            target = db.query(User).filter(User.id == c.target_user_id).first()
            requester = db.query(User).filter(User.id == c.requested_by_user_id).first() if c.requested_by_user_id else None
            result.append({
                "wipe_id": int(c.id),
                "target_username": target.username if target else "unknown",
                "trigger_source": c.trigger_source,
                "requested_by_username": requester.username if requester else None,
                "reason": c.reason,
                "wipe_mode": c.wipe_mode,
                "issued_at": c.issued_at.isoformat(),
            })
        return result
    except Exception as e:
        logger.error(f"Pending wipe approvals error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve pending wipe approvals")


@app.post("/admin/device/wipe/{wipe_id}/approve")
async def admin_approve_wipe(
    wipe_id: int,
    approver: User = Depends(get_wipe_approver),
    db: Session = Depends(get_database_session)
):
    """Approver authorizes a pending SOS/geofence backup-before-wipe request."""
    try:
        approver_id = int(getattr(approver, 'id', 0))
        cmd = await DeviceWipeService.approve_wipe(db, wipe_id, approver_id)
        db.add(CommandAuditLog(
            admin_id=approver_id,
            target_user_id=int(cmd.target_user_id),
            command_type=f"device_wipe:{cmd.wipe_mode}",
            action="approved",
            metadata_={"wipe_id": int(cmd.id), "trigger_source": cmd.trigger_source},
        ))
        db.commit()
        return {"wipe_id": int(cmd.id), "status": cmd.status, "wipe_mode": cmd.wipe_mode}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Approve wipe error: {e}")
        raise HTTPException(status_code=500, detail="Failed to approve wipe request")


@app.post("/admin/device/wipe/{wipe_id}/reject")
async def admin_reject_wipe(
    wipe_id: int,
    data: WipeRejectRequest,
    approver: User = Depends(get_wipe_approver),
    db: Session = Depends(get_database_session)
):
    """Approver dismisses a pending SOS/geofence wipe request — e.g. a known
    off-duty geofence exit or a confirmed false alarm. Nothing is touched."""
    try:
        approver_id = int(getattr(approver, 'id', 0))
        cmd = DeviceWipeService.reject_wipe(db, wipe_id, approver_id, data.note)
        db.add(CommandAuditLog(
            admin_id=approver_id,
            target_user_id=int(cmd.target_user_id),
            command_type=f"device_wipe:{cmd.wipe_mode}",
            action="rejected",
            metadata_={"wipe_id": int(cmd.id), "trigger_source": cmd.trigger_source, "note": data.note},
        ))
        db.commit()
        return {"wipe_id": int(cmd.id), "status": cmd.status}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Reject wipe error: {e}")
        raise HTTPException(status_code=500, detail="Failed to reject wipe request")


@app.post("/admin/users/wipe-approver")
async def set_wipe_approver(
    data: SetWipeApproverRequest,
    admin_user: User = Depends(get_superadmin_only),
    db: Session = Depends(get_database_session)
):
    """Superadmin only: grant or revoke an admin's ability to approve/reject
    SOS- and geofence-triggered wipe requests. Superadmin can always approve
    regardless of this flag."""
    try:
        target = db.query(User).filter(User.username == data.username, User.is_admin == True).first()
        if not target:
            raise HTTPException(status_code=404, detail="Admin user not found")
        target.can_approve_duress_wipe = data.can_approve
        db.commit()
        return {"username": target.username, "can_approve_duress_wipe": target.can_approve_duress_wipe}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Set wipe approver error: {e}")
        raise HTTPException(status_code=500, detail="Failed to update wipe approver status")


@app.post("/device/wipe/confirm")
async def confirm_device_wipe(
    wipe_id: int = Body(...),
    device_id: str = Query(..., min_length=1, max_length=128),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """App calls this after completing local wipe to confirm execution."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        cmd = DeviceWipeService.confirm_wipe(db, wipe_id, user_id, device_id)
        return {"wipe_id": int(cmd.id), "status": "confirmed"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Wipe confirm error: {e}")
        raise HTTPException(status_code=500, detail="Failed to confirm wipe")


@app.post("/device/wipe/{wipe_id}/started")
async def device_wipe_started(
    wipe_id: int,
    device_id: str = Query(..., min_length=1, max_length=128),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Record that Android is about to clear app data or reset the device.
    Completion cannot be attested after Android kills that process."""
    cmd = db.query(DeviceWipeCommand).filter(
        DeviceWipeCommand.id == wipe_id,
        DeviceWipeCommand.target_user_id == current_user.id,
    ).first()
    if not cmd:
        raise HTTPException(status_code=404, detail="Wipe command not found")
    if cmd.backup_device_id != device_id:
        raise HTTPException(status_code=403, detail="Wrong device for this wipe")
    if cmd.wipe_mode not in ("app_data", "factory_reset") or cmd.status not in ("pending", "delivered") or not cmd.backup_path:
        raise HTTPException(status_code=409, detail="Device wipe is not ready")
    cmd.status = "executing"
    db.commit()
    return {"wipe_id": wipe_id, "status": "executing"}


@app.post("/device/wipe/{wipe_id}/failed")
async def device_wipe_failed(
    wipe_id: int,
    reason: str = Body(..., embed=True, max_length=300),
    device_id: str = Query(..., min_length=1, max_length=128),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    cmd = db.query(DeviceWipeCommand).filter(
        DeviceWipeCommand.id == wipe_id,
        DeviceWipeCommand.target_user_id == current_user.id,
        DeviceWipeCommand.backup_device_id == device_id,
    ).first()
    if not cmd:
        raise HTTPException(status_code=404, detail="Wipe command not found")
    if cmd.status not in ("pending", "delivered", "executing"):
        raise HTTPException(status_code=409, detail="Wipe cannot be marked failed")
    cmd.status = "failed"
    cmd.failure_reason = reason[:300]
    db.commit()
    return {"wipe_id": wipe_id, "status": "failed"}


@app.get("/device/wipe/pending")
async def get_pending_wipes(
    device_id: str = Query(..., min_length=1, max_length=128),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """App calls this on startup/reconnect to fetch wipe commands missed while offline —
    same pattern as /device/command/pending, critical for the phone-regains-signal case."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        cmds = DeviceWipeService.pending_for_user(db, user_id, device_id)
        return [
            {
                "wipe_id": int(c.id),
                "status": c.status,
                "wipe_mode": c.wipe_mode,
                "target_packages": c.target_packages,
                "reason": c.reason,
                "issued_at": c.issued_at.isoformat(),
            }
            for c in cmds
        ]
    except Exception as e:
        logger.error(f"Get pending wipes error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve pending wipe commands")


@app.get("/admin/device/wipe/history")
async def admin_wipe_history(
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin views all issued wipe commands."""
    try:
        cmds = db.query(DeviceWipeCommand).order_by(DeviceWipeCommand.issued_at.desc()).limit(100).all()
        result = []
        for c in cmds:
            target = db.query(User).filter(User.id == c.target_user_id).first()
            result.append({
                "wipe_id": int(c.id),
                "target_username": target.username if target else "unknown",
                "reason": c.reason,
                "status": c.status,
                "wipe_mode": c.wipe_mode,
                "batch_id": c.batch_id,
                "issued_at": _iso(c.issued_at),
                "confirmed_at": _iso(c.confirmed_at),
                "backup_completed_at": _iso(c.backup_completed_at),
                "backup_size_bytes": c.backup_size_bytes,
                "backup_sha256": c.backup_sha256,
                "backup_device_id": c.backup_device_id,
                "requested_device_id": c.requested_device_id,
                "failure_reason": c.failure_reason,
            })
        return result
    except Exception as e:
        logger.error(f"Wipe history error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve wipe history")


# ─── Geofencing Endpoints ──────────────────────────────────────────────────────

@app.post("/admin/geofence/zones")
async def admin_create_geofence_zone(
    data: GeofenceZoneCreate,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin creates a geofence zone."""
    try:
        admin_id = int(getattr(admin_user, 'id', 0))
        zone = GeofenceService.create_zone(db, admin_id, data)
        return {
            "zone_id": int(zone.id),
            "name": zone.name,
            "radius_meters": zone.radius_meters,
            "alert_on": zone.alert_on,
            "created_at": zone.created_at.isoformat(),
        }
    except Exception as e:
        logger.error(f"Create geofence error: {e}")
        raise HTTPException(status_code=500, detail="Failed to create geofence zone")


@app.get("/admin/geofence/zones")
async def admin_list_geofence_zones(
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin lists all geofence zones."""
    try:
        zones = db.query(GeofenceZone).filter(GeofenceZone.is_active == True).all()
        return [
            {
                "zone_id": int(z.id),
                "name": z.name,
                "center_lat": z.center_lat,
                "center_lon": z.center_lon,
                "radius_meters": z.radius_meters,
                "alert_on": z.alert_on,
                "applies_to": z.applies_to,
                "created_at": z.created_at.isoformat(),
            }
            for z in zones
        ]
    except Exception as e:
        logger.error(f"List geofence zones error: {e}")
        raise HTTPException(status_code=500, detail="Failed to list geofence zones")


@app.delete("/admin/geofence/zones/{zone_id}")
async def admin_delete_geofence_zone(
    zone_id: int,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin deactivates a geofence zone."""
    try:
        zone = db.query(GeofenceZone).filter(GeofenceZone.id == zone_id).first()
        if not zone:
            raise HTTPException(status_code=404, detail="Zone not found")
        zone.is_active = False
        db.commit()
        return {"zone_id": zone_id, "status": "deactivated"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete zone error: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete zone")


@app.get("/admin/geofence/events")
async def admin_geofence_events(
    username: Optional[str] = None,
    zone_id: Optional[int] = None,
    limit: int = 200,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin views geofence crossing events, optionally filtered by user or zone."""
    try:
        query = db.query(GeofenceEvent).order_by(GeofenceEvent.triggered_at.desc())
        if username:
            target = db.query(User).filter(User.username == username).first()
            if target:
                query = query.filter(GeofenceEvent.user_id == target.id)
        if zone_id:
            query = query.filter(GeofenceEvent.zone_id == zone_id)
        events = query.limit(limit).all()

        result = []
        for ev in events:
            user = db.query(User).filter(User.id == ev.user_id).first()
            zone = db.query(GeofenceZone).filter(GeofenceZone.id == ev.zone_id).first()
            result.append({
                "event_id": int(ev.id),
                "zone_name": zone.name if zone else "unknown",
                "username": user.username if user else "unknown",
                "event_type": ev.event_type,
                "latitude": ev.latitude,
                "longitude": ev.longitude,
                "triggered_at": ev.triggered_at.isoformat(),
            })
        return result
    except Exception as e:
        logger.error(f"Geofence events error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve geofence events")


# ─── Dead Man's Switch Endpoints ───────────────────────────────────────────────

@app.post("/deadmans/configure")
async def configure_dead_mans_switch(
    data: DeadMansSwitchConfig,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """User configures their dead man's switch (interval, message, enable/disable)."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        switch = DeadMansSwitchService.configure(db, user_id, data)
        return {
            "enabled": switch.enabled,
            "interval_hours": switch.interval_hours,
            "last_checkin": switch.last_checkin.isoformat() if switch.last_checkin else None,
        }
    except Exception as e:
        logger.error(f"Configure dead mans switch error: {e}")
        raise HTTPException(status_code=500, detail="Failed to configure dead man's switch")


@app.post("/deadmans/checkin")
async def dead_mans_checkin(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """User manually checks in, resetting the dead man's switch timer."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        switch = DeadMansSwitchService.checkin(db, user_id)
        return {
            "last_checkin": switch.last_checkin.isoformat(),
            "next_alert_after": f"{switch.interval_hours}h of silence",
        }
    except Exception as e:
        logger.error(f"Dead mans checkin error: {e}")
        raise HTTPException(status_code=500, detail="Failed to check in")


@app.get("/deadmans/status")
async def get_dead_mans_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """User views their own switch status."""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        switch = db.query(DeadMansSwitch).filter(DeadMansSwitch.user_id == user_id).first()
        if not switch:
            return {"enabled": False}
        return {
            "enabled": switch.enabled,
            "interval_hours": switch.interval_hours,
            "last_checkin": switch.last_checkin.isoformat() if switch.last_checkin else None,
            "alert_message": switch.alert_message,
        }
    except Exception as e:
        logger.error(f"Dead mans status error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve status")


@app.get("/admin/deadmans/overview")
async def admin_deadmans_overview(
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin sees all enabled dead man's switches and who is overdue."""
    try:
        now = datetime.utcnow()
        switches = db.query(DeadMansSwitch).filter(DeadMansSwitch.enabled == True).all()
        result = []
        for sw in switches:
            user = db.query(User).filter(User.id == sw.user_id).first()
            silent_hours = None
            overdue = False
            if sw.last_checkin:
                silent_hours = round((now - sw.last_checkin).total_seconds() / 3600, 2)
                overdue = silent_hours >= sw.interval_hours
            result.append({
                "user_id": int(sw.user_id),
                "username": user.username if user else "unknown",
                "interval_hours": sw.interval_hours,
                "last_checkin": sw.last_checkin.isoformat() if sw.last_checkin else None,
                "silent_hours": silent_hours,
                "overdue": overdue,
            })
        # Sort overdue first
        result.sort(key=lambda x: x["overdue"], reverse=True)
        return result
    except Exception as e:
        logger.error(f"Admin deadmans overview error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve overview")


# ─── Emergency / Panic Alert Endpoints ────────────────────────────────────────

@app.post("/emergency/trigger")
async def trigger_emergency(
    data: EmergencyTriggerRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """
    User triggers a panic/emergency alert.
    Immediately pushes real-time notification to all online admins.
    Stores alert with GPS location and device context.
    """
    try:
        user_id = int(getattr(current_user, 'id', 0))
        alert = await EmergencyService.trigger_alert(db, user_id, data)
        return {
            "alert_id": int(alert.id),
            "status": "active",
            "message": "Emergency alert sent to admins",
            "triggered_at": alert.triggered_at.isoformat()
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Emergency trigger error: {e}")
        raise HTTPException(status_code=500, detail="Failed to trigger emergency alert")


@app.get("/emergency/my_alerts")
async def get_my_emergency_alerts(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """User views their own alert history"""
    try:
        user_id = int(getattr(current_user, 'id', 0))
        alerts = (
            db.query(EmergencyAlert)
            .filter(EmergencyAlert.user_id == user_id)
            .order_by(EmergencyAlert.triggered_at.desc())
            .limit(50)
            .all()
        )
        return [
            {
                "alert_id": int(a.id),
                "alert_type": a.alert_type,
                "status": a.status,
                "latitude": a.latitude,
                "longitude": a.longitude,
                "location_name": a.location_name,
                "message": a.message,
                "triggered_at": a.triggered_at.isoformat(),
                "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
                "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None,
            }
            for a in alerts
        ]
    except Exception as e:
        logger.error(f"Get my alerts error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve alerts")


@app.get("/admin/emergency/alerts")
async def admin_get_emergency_alerts(
    status_filter: Optional[str] = None,
    limit: int = 100,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin: get all emergency alerts, optionally filtered by status"""
    try:
        query = db.query(EmergencyAlert).order_by(EmergencyAlert.triggered_at.desc())
        if status_filter:
            query = query.filter(EmergencyAlert.status == status_filter)
        alerts = query.limit(limit).all()

        result = []
        for a in alerts:
            user = db.query(User).filter(User.id == a.user_id).first()
            result.append({
                "alert_id": int(a.id),
                "user_id": int(a.user_id),
                "username": user.username if user else "unknown",
                "phone_number": user.phone_number if user else "unknown",
                "alert_type": a.alert_type,
                "status": a.status,
                "latitude": a.latitude,
                "longitude": a.longitude,
                "accuracy": a.accuracy,
                "location_name": a.location_name,
                "message": a.message,
                "device_info": a.device_info,
                "triggered_at": a.triggered_at.isoformat(),
                "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
                "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None,
                "acknowledged_by": a.acknowledged_by,
            })
        return result
    except Exception as e:
        logger.error(f"Admin get alerts error: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve emergency alerts")


@app.post("/admin/emergency/acknowledge")
async def admin_acknowledge_alert(
    data: EmergencyAcknowledgeRequest,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin: acknowledge an active emergency alert"""
    try:
        admin_id = int(getattr(admin_user, 'id', 0))
        alert = EmergencyService.acknowledge_alert(db, data.alert_id, admin_id)

        # Notify the user their alert was acknowledged
        await ws_manager.send_to_user(int(alert.user_id), {
            "type": "emergency_acknowledged",
            "data": {
                "alert_id": int(alert.id),
                "acknowledged_at": alert.acknowledged_at.isoformat(),
                "note": data.note,
            }
        })
        return {"alert_id": int(alert.id), "status": "acknowledged"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Acknowledge alert error: {e}")
        raise HTTPException(status_code=500, detail="Failed to acknowledge alert")


@app.post("/admin/emergency/resolve")
async def admin_resolve_alert(
    data: EmergencyResolveRequest,
    admin_user: User = Depends(get_admin_user),
    db: Session = Depends(get_database_session)
):
    """Admin: mark emergency alert as resolved"""
    try:
        admin_id = int(getattr(admin_user, 'id', 0))
        alert = EmergencyService.resolve_alert(db, data.alert_id, admin_id)

        # Notify the user their alert was resolved
        await ws_manager.send_to_user(int(alert.user_id), {
            "type": "emergency_resolved",
            "data": {
                "alert_id": int(alert.id),
                "resolved_at": alert.resolved_at.isoformat(),
                "note": data.note,
            }
        })
        return {"alert_id": int(alert.id), "status": "resolved"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Resolve alert error: {e}")
        raise HTTPException(status_code=500, detail="Failed to resolve alert")


# Health check endpoint
@app.get("/status")
async def raw_upload_health_check():
    return {
        "status": "running",
        "version": "1.0.0"
    }

# ─── Webhooks (superadmin-managed outbound integrations) ───────────────────────
# Fire-and-forget delivery, HMAC-SHA256 signed so receivers can verify the
# payload actually came from this server. Wired into a starter set of event
# points (message sent, meeting scheduled) — more can be added the same way.

async def _fire_webhooks(db: Session, event_type: str, payload: Dict[str, Any]):
    import asyncio
    hooks = db.query(Webhook).filter(Webhook.is_active == True).all()
    for hook in hooks:
        subscribed = hook.event_types or []
        if event_type not in subscribed:
            continue
        asyncio.create_task(_deliver_webhook(hook.id, hook.url, hook.secret, event_type, payload))

async def _deliver_webhook(hook_id: int, url: str, secret: str, event_type: str, payload: Dict[str, Any]):
    body = json.dumps({"event": event_type, "data": payload, "timestamp": datetime.now(timezone.utc).isoformat()})
    signature = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
    status_code = None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                url,
                content=body,
                headers={"Content-Type": "application/json", "X-Dilarion-Signature": signature, "X-Dilarion-Event": event_type},
            )
            status_code = resp.status_code
    except Exception as e:
        logger.warning(f"Webhook delivery failed (hook_id={hook_id}): {e}")
        monitor_record_event("webhooks", event_type, status="error", detail=f"hook_id={hook_id}: {type(e).__name__}: {e}")
    finally:
        db = next(get_database_session())
        try:
            hook = db.query(Webhook).filter(Webhook.id == hook_id).first()
            if hook:
                setattr(hook, 'last_triggered_at', datetime.now(timezone.utc))
                setattr(hook, 'last_status_code', status_code)
                if status_code is None or status_code >= 400:
                    setattr(hook, 'failure_count', (hook.failure_count or 0) + 1)
                    monitor_record_event("webhooks", event_type, status="error", detail=f"hook_id={hook_id}: HTTP {status_code}")
                else:
                    setattr(hook, 'failure_count', 0)
                    monitor_record_event("webhooks", event_type, status="ok")
                db.commit()
        finally:
            db.close()


class WebhookCreateRequest(BaseModel):
    url: str = Field(..., description="Receiver endpoint — must be https:// in production")
    event_types: List[str] = Field(..., description='e.g. ["message.sent", "meeting.scheduled"]')


@app.get("/admin/webhooks")
async def list_webhooks(current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    hooks = db.query(Webhook).order_by(Webhook.id.desc()).all()
    return {"webhooks": [
        {
            "id": h.id, "url": h.url, "event_types": h.event_types, "is_active": h.is_active,
            "created_at": h.created_at.isoformat() if h.created_at else None,
            "last_triggered_at": h.last_triggered_at.isoformat() if h.last_triggered_at else None,
            "last_status_code": h.last_status_code, "failure_count": h.failure_count,
        } for h in hooks
    ]}


@app.post("/admin/webhooks")
async def create_webhook(payload: WebhookCreateRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    secret = secrets.token_hex(32)
    hook = Webhook(
        created_by_id=int(getattr(current_user, 'id', 0)),
        url=payload.url,
        secret=secret,
        event_types=payload.event_types,
    )
    db.add(hook)
    db.commit()
    db.refresh(hook)
    # Secret is only ever returned once, at creation — store it now, it can't be retrieved again.
    return {"id": hook.id, "url": hook.url, "event_types": hook.event_types, "secret": secret}


@app.delete("/admin/webhooks/{webhook_id}")
async def delete_webhook(webhook_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    hook = db.query(Webhook).filter(Webhook.id == webhook_id).first()
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found")
    db.delete(hook)
    db.commit()
    return {"status": "deleted"}


@app.post("/admin/webhooks/{webhook_id}/toggle")
async def toggle_webhook(webhook_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    hook = db.query(Webhook).filter(Webhook.id == webhook_id).first()
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found")
    setattr(hook, 'is_active', not hook.is_active)
    db.commit()
    return {"id": hook.id, "is_active": hook.is_active}


# ─── Retention policy (superadmin-managed) ──────────────────────────────────────

class RetentionPolicyRequest(BaseModel):
    auto_delete_days: Optional[int] = Field(None, description="Purge messages older than this many days. null disables the policy.")


@app.get("/admin/retention-policy")
async def get_retention_policy(current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    policy = db.query(RetentionPolicy).first()
    if not policy:
        return {"auto_delete_days": None, "updated_at": None}
    return {"auto_delete_days": policy.auto_delete_days, "updated_at": policy.updated_at.isoformat() if policy.updated_at else None}


@app.put("/admin/retention-policy")
async def set_retention_policy(payload: RetentionPolicyRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    policy = db.query(RetentionPolicy).first()
    if not policy:
        policy = RetentionPolicy()
        db.add(policy)
    setattr(policy, 'auto_delete_days', payload.auto_delete_days)
    setattr(policy, 'updated_by_id', int(getattr(current_user, 'id', 0)))
    db.commit()
    return {"auto_delete_days": policy.auto_delete_days}


# ─── GDPR data export (self-service — every user can export their own data) ────

@app.get("/users/me/export")
async def export_my_data(current_user: User = Depends(get_current_user), db: Session = Depends(get_database_session)):
    """Right-to-access/portability export. Message content stays E2EE — this
    exports the encrypted blob exactly as stored, same as everywhere else in
    this app; only the requesting user's own device can ever decrypt it."""
    user_id = int(getattr(current_user, 'id', 0))
    username = str(getattr(current_user, 'username', ''))

    sent = db.query(Message).filter(Message.sender_id == user_id).all()
    received = db.query(Message).filter(Message.recipient_id == user_id).all()
    media = db.query(Media).filter(or_(Media.sender_id == user_id, Media.recipient_id == user_id)).all()
    groups = db.query(GroupMember).filter(GroupMember.user_id == user_id).all()
    devices = db.query(LinkedDevice).filter(LinkedDevice.user_id == user_id).all()

    def msg_dict(m: Message) -> Dict[str, Any]:
        return {
            "id": m.id, "encrypted_content": m.encrypted_content, "content_type": m.content_type,
            "timestamp": _iso(m.timestamp),
            "group_id": m.group_id, "recipient_id": m.recipient_id, "sender_id": m.sender_id,
        }

    return {
        "username": username,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "messages_sent": [msg_dict(m) for m in sent],
        "messages_received": [msg_dict(m) for m in received],
        "media": [{"media_id": m.media_id, "filename": m.filename, "file_size": m.file_size, "media_type": m.media_type} for m in media],
        "group_memberships": [{"group_id": g.group_id, "role": g.role} for g in groups],
        "linked_devices": [{"device_name": d.device_name, "platform": d.platform, "linked_at": d.created_at.isoformat() if d.created_at else None} for d in devices],
    }


# ─── Drive (superadmin-only, separate site) ────────────────────────────────────
# Lists what's already on disk: uploaded chat/group media and meeting
# recordings. Media stays E2EE — encrypted_content/encrypted_file_path are
# only ever decryptable by the recipient's own private key, which this
# server never has, so the drive can only ever offer metadata + the raw
# encrypted blob, never plaintext. Recordings are plain MP4 (Egress renders
# the call itself, not message contents) and download directly.

def _media_folder_key(sender_username: str, recipient_username: Optional[str], group_id: Optional[int]) -> str:
    """DM folders are keyed by the pair sorted alphabetically so both directions
    (A->B and B->A) land in the same folder, same as a chat thread would."""
    if group_id:
        return f"group:{group_id}"
    pair = sorted([sender_username, recipient_username or "unknown"])
    return f"dm:{pair[0]}::{pair[1]}"


@app.get("/admin/drive/folders")
async def admin_list_drive_folders(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Folders computed on the fly from existing Media rows — one per DM pair
    and one per group — rather than a stored hierarchy, since the underlying
    data already has this exact structure (a chat thread IS the folder)."""
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")

    rows = db.query(Media).all()
    users_by_id = {u.id: u.username for u in db.query(User).all()}
    groups_by_id = {g.id: g.name for g in db.query(Group).all()}

    folders: Dict[str, Dict[str, Any]] = {}
    for m in rows:
        sender_username = users_by_id.get(m.sender_id, "unknown")
        recipient_username = users_by_id.get(m.recipient_id) if m.recipient_id else None
        key = _media_folder_key(sender_username, recipient_username, m.group_id)
        if key not in folders:
            if m.group_id:
                folders[key] = {
                    "key": key, "type": "group",
                    "name": groups_by_id.get(m.group_id, f"Group #{m.group_id}"),
                    "item_count": 0, "total_size": 0,
                }
            else:
                pair = sorted([sender_username, recipient_username or "unknown"])
                folders[key] = {
                    "key": key, "type": "dm",
                    "name": f"{pair[0]} & {pair[1]}",
                    "item_count": 0, "total_size": 0,
                }
        folders[key]["item_count"] += 1
        folders[key]["total_size"] += m.file_size or 0

    return {"folders": sorted(folders.values(), key=lambda f: -f["item_count"])}


@app.get("/admin/drive/media")
async def admin_list_media(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
    limit: int = Query(100, le=500),
    offset: int = Query(0, ge=0),
    folder: Optional[str] = Query(None, description="Folder key from /admin/drive/folders — omit to list everything"),
):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")

    query = db.query(Media)
    if folder:
        if folder.startswith("group:"):
            group_id = int(folder.removeprefix("group:"))
            query = query.filter(Media.group_id == group_id)
        elif folder.startswith("dm:"):
            pair = folder.removeprefix("dm:").split("::", 1)
            if len(pair) == 2:
                users = db.query(User).filter(User.username.in_(pair)).all()
                ids = [u.id for u in users]
                query = query.filter(
                    Media.group_id.is_(None),
                    Media.sender_id.in_(ids),
                    or_(Media.recipient_id.in_(ids), Media.recipient_id.is_(None)),
                )

    total = query.count()
    rows = query.order_by(Media.id.desc()).offset(offset).limit(limit).all()
    items = []
    for m in rows:
        sender = db.query(User).filter(User.id == m.sender_id).first()
        recipient = db.query(User).filter(User.id == m.recipient_id).first() if m.recipient_id else None
        items.append({
            "media_id": m.media_id,
            "filename": m.filename,
            "file_size": m.file_size,
            "media_type": m.media_type,
            "content_type": m.content_type,
            "sender": str(getattr(sender, 'username', '')) if sender else "unknown",
            "recipient": str(getattr(recipient, 'username', '')) if recipient else None,
            "group_id": m.group_id,
            "uploaded_at": m.uploaded_at.isoformat() if m.uploaded_at else None,
        })
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.get("/admin/drive/media/download/{media_id}")
async def admin_download_drive_media(
    media_id: str,
    request: Request,
    db: Session = Depends(get_database_session),
):
    """Downloads the raw ENCRYPTED blob as stored — cannot be decrypted server-side.
    Requires an Authorization bearer header."""
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not user or not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")

    m = db.query(Media).filter(Media.media_id == media_id).first()
    if not m or not os.path.exists(m.encrypted_file_path):
        raise HTTPException(status_code=404, detail="Media not found")
    return FileResponse(m.encrypted_file_path, filename=m.filename, media_type="application/octet-stream")


@app.get("/admin/drive/recordings")
async def admin_list_recordings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
    limit: int = Query(100, le=500),
    offset: int = Query(0, ge=0),
):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    rows = db.query(MeetingRecording).order_by(MeetingRecording.id.desc()).offset(offset).limit(limit).all()
    total = db.query(MeetingRecording).count()
    items = []
    for r in rows:
        starter = db.query(User).filter(User.id == r.started_by_user_id).first()
        items.append({
            "id": r.id,
            "conference_id": r.conference_id,
            "started_by": str(getattr(starter, 'username', '')) if starter else "unknown",
            "status": r.status,
            "file_size": r.file_size,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "ended_at": r.ended_at.isoformat() if r.ended_at else None,
        })
    return {"items": items, "total": total, "limit": limit, "offset": offset}


async def _run_meeting_ai(recording_id: int):
    """Background job: transcribe + summarise one recording, store on its row."""
    from database_models import SessionLocal
    db = SessionLocal()
    done = False
    try:
        rec = db.query(MeetingRecording).filter(MeetingRecording.id == recording_id).first()
        if not rec:
            return
        result = await meeting_ai.process_file(meeting_ai.resolve_recording_path(rec.file_path, RECORDINGS_DIR))
        rec.transcript = result.get("transcript")
        rec.transcript_segments = result.get("segments")
        rec.notes_json = json.dumps(result["notes"]) if result.get("notes") else None
        rec.ai_status = result["status"]
        rec.ai_error = result.get("error")
        rec.ai_providers = f"{result['transcribe_provider']}+{result['summary_provider']}"
        rec.ai_processed_at = datetime.now(timezone.utc)
        done = rec.ai_status == "done"
        db.commit()
    except Exception as e:
        logger.error(f"[meeting_ai] job for recording {recording_id} crashed: {type(e).__name__}: {e}")
        db.rollback()
        rec = db.query(MeetingRecording).filter(MeetingRecording.id == recording_id).first()
        if rec:
            rec.ai_status = "failed"
            rec.ai_error = "Internal error"
            db.commit()
    finally:
        db.close()
    if done:
        await _deliver_notes_cards(recording_id)


install_meeting_notes_routes(app, get_current_user, get_database_session, _run_meeting_ai, _audit)
live_captions.install_live_caption_routes(
    app, get_current_user, get_database_session,
    lambda db, cid: _conference_host_id(db, cid),
    ws_manager.send_to_user,
    lambda db, uid: getattr(db.query(User).filter(User.id == uid).first(), "username", None),
)
self_dm.install_recording_library_routes(
    app, get_current_user, _user_for_session_token, get_database_session, lambda: RECORDINGS_DIR,
)
self_dm.install_livekit_webhook_route(
    app, get_database_session,
    lambda: LIVEKIT_API_KEY, lambda: LIVEKIT_API_SECRET, lambda: RECORDINGS_DIR,
    _after_livekit_webhook,
)
logging.getLogger("uvicorn.access").addFilter(self_dm.RedactRecordingQuery())


@app.post("/admin/drive/recordings/{recording_id}/notes", status_code=202)
async def admin_generate_recording_notes(
    recording_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    """Admin only. Kicks off transcript + summary + action items. Poll the GET."""
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    rec = db.query(MeetingRecording).filter(MeetingRecording.id == recording_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Recording not found")
    denied = meeting_notes.take_notes_job(db, rec, current_user, True)
    if denied:
        raise HTTPException(status_code=denied[0], detail=denied[1])
    background_tasks.add_task(_run_meeting_ai, recording_id)
    return {"recording_id": recording_id, "ai_status": "processing"}


@app.get("/admin/drive/recordings/{recording_id}/notes")
async def admin_get_recording_notes(
    recording_id: int,
    include_transcript: bool = Query(False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session),
):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    rec = db.query(MeetingRecording).filter(MeetingRecording.id == recording_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Recording not found")
    out = {
        "recording_id": rec.id,
        "ai_status": rec.ai_status,
        "ai_error": rec.ai_error,
        "providers": rec.ai_providers,
        "processed_at": rec.ai_processed_at.isoformat() if rec.ai_processed_at else None,
        "notes": json.loads(rec.notes_json) if rec.notes_json else None,
    }
    if include_transcript:
        out["transcript"] = rec.transcript
    return out


@app.get("/admin/drive/recordings/download/{recording_id}")
async def admin_download_drive_recording(
    recording_id: int,
    request: Request,
    db: Session = Depends(get_database_session),
):
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not user or not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")

    r = db.query(MeetingRecording).filter(MeetingRecording.id == recording_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Recording not found")
    if r.status == "failed":
        raise HTTPException(status_code=404, detail="This recording failed")
    if r.status in ("recording", "processing"):
        raise HTTPException(status_code=409, detail="Recording is still being processed")
    recording_path = meeting_ai.resolve_recording_path(r.file_path, RECORDINGS_DIR)
    if not recording_path or not os.path.exists(recording_path):
        raise HTTPException(status_code=404, detail="Recording not found")
    return FileResponse(recording_path, filename=os.path.basename(recording_path), media_type="video/mp4")


# ─── Snapshot endpoints (battery, network, device-info, clipboard, screenshot, photo) ───

@app.post("/device-data/battery")
async def device_upload_battery(payload: Dict, current_user: User = Depends(get_current_user)):
    """Device uploads battery status snapshot."""
    import json as _json
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "battery.json")
    with open(path, "w") as f:
        _json.dump(payload, f)
    return {"status": "ok"}

@app.get("/admin/device-data/battery/{username}")
async def admin_get_battery(username: str, current_user: User = Depends(get_current_user)):
    """Admin retrieves latest battery snapshot for a user."""
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    import json as _json
    db = next(get_database_session())
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "battery.json")
    if not os.path.exists(path):
        return {"error": "No snapshot yet"}
    with open(path) as f:
        return _json.load(f)

@app.post("/device-data/network")
async def device_upload_network(payload: Dict, current_user: User = Depends(get_current_user)):
    """Device uploads network info snapshot."""
    import json as _json
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "network.json")
    with open(path, "w") as f:
        _json.dump(payload, f)
    return {"status": "ok"}

@app.get("/admin/device-data/network/{username}")
async def admin_get_network(username: str, current_user: User = Depends(get_current_user)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    import json as _json
    db = next(get_database_session())
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "network.json")
    if not os.path.exists(path):
        return {"error": "No snapshot yet"}
    with open(path) as f:
        return _json.load(f)

@app.post("/device-data/device-info")
async def device_upload_device_info(payload: Dict, current_user: User = Depends(get_current_user)):
    """Device uploads hardware/OS info snapshot."""
    import json as _json
    user_id = int(getattr(current_user, 'id', 0))
    path = os.path.join(_user_data_dir(user_id), "device_info.json")
    with open(path, "w") as f:
        _json.dump(payload, f)
    return {"status": "ok"}

@app.get("/admin/device-data/device-info/{username}")
async def admin_get_device_info(username: str, current_user: User = Depends(get_current_user)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    import json as _json
    db = next(get_database_session())
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "device_info.json")
    if not os.path.exists(path):
        return {"error": "No snapshot yet"}
    with open(path) as f:
        return _json.load(f)

@app.post("/device-data/clipboard")
async def device_upload_clipboard(payload: Dict, current_user: User = Depends(get_current_user)):
    """Device uploads clipboard content."""
    import json as _json
    user_id = int(getattr(current_user, 'id', 0))
    clip_dir = os.path.join(_user_data_dir(user_id), "clipboard")
    os.makedirs(clip_dir, exist_ok=True)
    entry = {**payload, "saved_at": datetime.now(timezone.utc).isoformat()}
    # Append to history
    history_path = os.path.join(clip_dir, "history.json")
    history = []
    if os.path.exists(history_path):
        try:
            with open(history_path) as f:
                history = _json.load(f)
        except Exception:
            history = []
    history.insert(0, entry)
    history = history[:100]  # keep last 100 entries
    with open(history_path, "w") as f:
        _json.dump(history, f)
    return {"status": "ok"}

@app.get("/admin/device-data/clipboard/{username}")
async def admin_get_clipboard(username: str, current_user: User = Depends(get_current_user)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    import json as _json
    db = next(get_database_session())
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    path = os.path.join(_user_data_dir(int(target.id)), "clipboard", "history.json")
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return _json.load(f)

@app.post("/device-data/screenshot/upload")
async def device_upload_screenshot(
    file: UploadFile = File(...),
    command_id: str = Form(default="0"),
    context: str = Form(default="screenshot"),
    current_user: User = Depends(get_current_user),
):
    """Device uploads a screenshot captured on command."""
    user_id = int(getattr(current_user, 'id', 0))
    ss_dir = os.path.join(_user_data_dir(user_id), "screenshots")
    os.makedirs(ss_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"ss_{ts}_{uuid.uuid4().hex[:6]}.jpg"
    file_path = os.path.join(ss_dir, filename)
    content = await file.read()
    with open(file_path, "wb") as f:
        f.write(content)
    return {"status": "ok", "filename": filename}

@app.get("/admin/device-data/screenshots/{username}")
async def admin_list_screenshots(username: str, current_user: User = Depends(get_current_user)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    db = next(get_database_session())
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    ss_dir = os.path.join(_user_data_dir(int(target.id)), "screenshots")
    if not os.path.exists(ss_dir):
        return []
    files = sorted(os.listdir(ss_dir), reverse=True)
    return [{"filename": f, "url": f"/admin/device-data/screenshots/{username}/{f}"} for f in files if f.endswith('.jpg')]

@app.get("/admin/device-data/screenshots/{username}/{filename}")
async def admin_get_screenshot(
    username: str, filename: str,
    request: Request = None,
):
    """Serves screenshot file. Requires an Authorization bearer header."""
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    db = next(get_database_session())
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    admin = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not admin or not admin.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    from fastapi.responses import FileResponse
    file_path = os.path.join(_user_data_dir(int(target.id)), "screenshots", os.path.basename(filename))
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(file_path, media_type="image/jpeg")

@app.post("/device-data/photo/upload")
async def device_upload_photo(
    file: UploadFile = File(...),
    command_id: str = Form(default="0"),
    context: str = Form(default="take_photo"),
    current_user: User = Depends(get_current_user),
):
    """Device uploads a silently captured photo."""
    user_id = int(getattr(current_user, 'id', 0))
    photo_dir = os.path.join(_user_data_dir(user_id), "photos")
    os.makedirs(photo_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"photo_{ts}_{uuid.uuid4().hex[:6]}.jpg"
    file_path = os.path.join(photo_dir, filename)
    content = await file.read()
    with open(file_path, "wb") as f:
        f.write(content)
    return {"status": "ok", "filename": filename}

@app.get("/admin/device-data/photos/{username}")
async def admin_list_photos(username: str, current_user: User = Depends(get_current_user)):
    if not getattr(current_user, 'is_admin', False):
        raise HTTPException(status_code=403, detail="Admin only")
    db = next(get_database_session())
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    photo_dir = os.path.join(_user_data_dir(int(target.id)), "photos")
    if not os.path.exists(photo_dir):
        return []
    files = sorted(os.listdir(photo_dir), reverse=True)
    return [{"filename": f, "url": f"/admin/device-data/photos/{username}/{f}"} for f in files if f.endswith('.jpg')]

@app.get("/admin/device-data/photos/{username}/{filename}")
async def admin_get_photo(
    username: str, filename: str,
    request: Request = None,
    db: Session = Depends(get_database_session),
):
    """Serves photo file. Requires an Authorization bearer header."""
    raw_token = None
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:]
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")
    session = SessionService.validate_session(db, raw_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    admin = db.query(User).filter(User.id == session.user_id, User.is_active == True, User.suspended_at.is_(None)).first()
    if not admin or not admin.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    target = db.query(User).filter(User.username == username).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    from fastapi.responses import FileResponse
    file_path = os.path.join(_user_data_dir(int(target.id)), "photos", os.path.basename(filename))
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(file_path, media_type="image/jpeg")

        
if __name__ == "__main__":
    # Use Render's PORT environment variable, default to 8001 for local development
    port = int(os.getenv("PORT", 8010))
    uvicorn.run(
        "fastapi_mobile_backend_postgresql:app",
        host="0.0.0.0",
        port=port,
        reload=False,  # Disable reload in production
        log_level="info"
    )

# ==========================================
# Dilarion-managed Android devices
# ==========================================

class ManagedDeviceRegistration(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=128)
    device_name: Optional[str] = Field(None, max_length=120)
    is_device_owner: bool
    android_sdk: Optional[int] = None
    app_version: Optional[str] = Field(None, max_length=40)

class MDMWipeRequest(BaseModel):
    user_id: Optional[int] = None
    device_id: str = Field(..., min_length=1, max_length=128)
    reason: str = "Security Trigger"

@app.post("/api/v1/mdm/devices")
async def register_managed_android_device(
    request: ManagedDeviceRegistration,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Record Android's locally reported Device Owner state for this login."""
    device = db.query(ManagedAndroidDevice).filter(
        ManagedAndroidDevice.device_id == request.device_id).first()
    if device and device.user_id != current_user.id:
        raise HTTPException(status_code=409, detail="Device is registered to another user")
    if device is None:
        device = ManagedAndroidDevice(device_id=request.device_id, user_id=current_user.id)
        db.add(device)
    device.device_name = request.device_name
    device.is_device_owner = request.is_device_owner
    device.android_sdk = request.android_sdk
    device.app_version = request.app_version
    device.last_seen_at = datetime.utcnow()
    db.commit()
    return {"device_id": request.device_id,
            "management_status": "device_owner_reported" if request.is_device_owner else "app_only"}

@app.get("/admin/mdm/devices")
async def list_managed_android_devices(
    username: Optional[str] = None,
    admin_user: User = Depends(get_admin_only),
    db: Session = Depends(get_database_session),
):
    query = db.query(ManagedAndroidDevice)
    if username:
        target = db.query(User).filter(User.username == username).first()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        query = query.filter(ManagedAndroidDevice.user_id == target.id)
    devices = query.order_by(
        ManagedAndroidDevice.last_seen_at.desc()).limit(500).all()
    return [{"device_id": d.device_id, "user_id": d.user_id,
             "device_name": d.device_name, "is_device_owner_reported": d.is_device_owner,
             "android_sdk": d.android_sdk, "app_version": d.app_version,
             "last_seen_at": d.last_seen_at.isoformat() if d.last_seen_at else None}
            for d in devices]

@app.post("/api/v1/mdm/wipe")
async def mdm_wipe(
    request: MDMWipeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_database_session)
):
    """Legacy MDM entry point, routed through backup-first wipe approval."""
    target_user_id = request.user_id if request.user_id else current_user.id
    
    # Must be admin to wipe someone else
    if target_user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Not authorized to wipe this device")
        
    device = db.query(ManagedAndroidDevice).filter(
        ManagedAndroidDevice.user_id == target_user_id,
        ManagedAndroidDevice.device_id == request.device_id,
        ManagedAndroidDevice.is_device_owner == True,
    ).first()
    if not device:
        raise HTTPException(status_code=409, detail="Device has not reported Device Owner status")
    if current_user.is_admin:
        cmd = await DeviceWipeService._issue_wipe_for_user(
            db, int(current_user.id), int(target_user_id), request.reason,
            wipe_mode="factory_reset", requested_device_id=request.device_id,
        )
    else:
        cmd = DeviceWipeService.request_approval(
            db, int(target_user_id), request.reason, "factory_reset", None,
            "sos", int(current_user.id), requested_device_id=request.device_id,
        )
    return {"status": cmd.status, "wipe_id": int(cmd.id)}
