"""Tell people when a document, file or folder is shared with them.

Three channels, all best effort (a failure never fails the share):
  * in-app: a `drive_item_shared` event on the user's live connection. The
    desktop app shows a toast; the Android app shows a notification from its
    background service (it keeps that connection open).
  * push: APNs for iOS devices (push_notifications.push_to_user), which
    respects quiet hours / do not disturb.
  * email: a short note with a link to Drive, when the person has an address.

The message names the item and who shared it; it never includes content.

Settings: DRIVE_APP_URL (default https://drivedilarion.eibstratoc.com),
DRIVE_SHARE_EMAILS ("false" turns email off).
"""

import html
import logging
import os
import threading
from typing import Callable, Optional

from .models import DriveItem

logger = logging.getLogger(__name__)

APP_URL = os.environ.get("DRIVE_APP_URL", "https://drivedilarion.eibstratoc.com").strip().rstrip("/")
ROLE_TEXT = {"viewer": "view", "editor": "edit"}
KIND_TEXT = {"document": "document", "folder": "folder", "file": "file"}


def emails_enabled() -> bool:
    return os.environ.get("DRIVE_SHARE_EMAILS", "true").strip().lower() not in {"0", "false", "no", "off"}


def app_link(item: DriveItem) -> str:
    """Where the Drive web app opens this item."""
    if item.kind == "document":
        return f"{APP_URL}/docs/{item.id}"
    if item.kind == "folder":
        return f"{APP_URL}/drive/folders/{item.id}"
    return f"{APP_URL}/drive/view/{item.id}"


def _name(user) -> str:
    return (getattr(user, "full_name", None) or getattr(user, "username", None) or "A colleague").strip()


def headline(item: DriveItem, sharer, role: str, changed: bool) -> str:
    kind = KIND_TEXT.get(item.kind, "item")
    if changed:
        return f"{_name(sharer)} changed your access to the {kind} “{item.name}”: you can now {ROLE_TEXT.get(role, role)} it"
    return f"{_name(sharer)} shared the {kind} “{item.name}” with you (can {ROLE_TEXT.get(role, role)})"


def event(item: DriveItem, sharer, role: str, changed: bool) -> dict:
    return {
        "type": "drive_item_shared",
        "data": {
            "item_id": item.id,
            "name": item.name,
            "kind": item.kind,
            "role": role,
            "changed": changed,
            "shared_by": getattr(sharer, "username", None),
            "shared_by_name": _name(sharer),
            "organization_id": item.organization_id,
            "url": app_link(item),
            "text": headline(item, sharer, role, changed),
        },
    }


def email_bodies(item: DriveItem, sharer, recipient, role: str) -> tuple:
    link = app_link(item)
    kind = KIND_TEXT.get(item.kind, "item")
    who = _name(sharer)
    hello = _name(recipient)
    subject = f"{who} shared “{item.name}” with you on Dilarion"
    text = (f"Hi {hello},\n\n{who} shared the {kind} “{item.name}” with you on Dilarion Drive. "
            f"You can {ROLE_TEXT.get(role, role)} it.\n\nOpen it: {link}\n\n"
            "Sign in with your Dilarion account to open it. If you weren't expecting this, you can ignore this email.\n")
    h = html.escape
    body = f"""<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:520px;margin:0 auto;color:#1b2733">
  <p style="font-size:15px">Hi {h(hello)},</p>
  <p style="font-size:15px"><strong>{h(who)}</strong> shared the {h(kind)} <strong>“{h(item.name)}”</strong> with you on Dilarion Drive. You can {h(ROLE_TEXT.get(role, role))} it.</p>
  <p style="margin:24px 0"><a href="{h(link)}" style="background:#078fc5;color:#fff;text-decoration:none;padding:11px 18px;border-radius:8px;font-weight:600">Open in Dilarion</a></p>
  <p style="font-size:12px;color:#6b7785">Sign in with your Dilarion account to open it. If you weren't expecting this, you can ignore this email.</p>
</div>"""
    return subject, text, body


async def notify_share(db, item: DriveItem, sharer, recipient, role: str, changed: bool,
                       notify: Optional[Callable] = None, send_email: Optional[Callable] = None) -> None:
    """Send all channels. Call after the share is committed."""
    payload = event(item, sharer, role, changed)
    if notify:
        try:
            await notify([int(recipient.id)], payload)
        except Exception as exc:  # noqa: BLE001
            logger.warning("drive share: live notify failed: %s", exc)
    try:
        from push_notifications import push_to_user

        title = "Shared with you" if not changed else "Access changed"
        await push_to_user(db, int(recipient.id), title, payload["data"]["text"])
    except Exception as exc:  # noqa: BLE001
        logger.debug("drive share: push skipped: %s", exc)
    email = (getattr(recipient, "email", None) or "").strip()
    if send_email and email and not changed and emails_enabled():
        subject, text, body = email_bodies(item, sharer, recipient, role)

        def _send():
            try:
                send_email(email, subject, text, body)
            except Exception as exc:  # noqa: BLE001
                logger.warning("drive share: email failed: %s", exc)
        # SMTP can take seconds; the share response should not wait for it.
        threading.Thread(target=_send, daemon=True, name="drive-share-email").start()
