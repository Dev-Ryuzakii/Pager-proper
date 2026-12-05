"""People you already know in a group or organization you're invited to.

Invite previews (group links and guest organization links) show, like
WhatsApp, the faces of the people you know there and a line such as
"Ada + 3 mutuals", next to the total member count.

"People you know" are the people you've had a direct conversation with,
plus phone contacts the app matched (contact_matches). Nobody else in the
group is named or shown.
"""
from typing import Dict, Iterable, List, Optional

from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from database_models import Message, User

PREVIEW_FACES = 5


def _known_people(db: Session, me_id: int) -> Dict[int, tuple]:
    """user id -> (last direct message time or None, saved contact name or None)."""
    partner = case((Message.sender_id == me_id, Message.recipient_id), else_=Message.sender_id)
    rows = (db.query(partner.label("uid"), func.max(Message.timestamp).label("last"))
            .filter(Message.group_id.is_(None), Message.recipient_id.isnot(None),
                    or_(Message.sender_id == me_id, Message.recipient_id == me_id))
            .group_by(partner).all())
    known: Dict[int, tuple] = {int(uid): (last, None) for uid, last in rows if uid is not None}
    try:
        from org_roles import ContactMatch
        for uid, name in db.query(ContactMatch.matched_user_id, ContactMatch.contact_name).filter(
                ContactMatch.owner_id == me_id).all():
            last = known.get(int(uid), (None, None))[0]
            known[int(uid)] = (last, name)
    except Exception:  # contact matching not installed
        pass
    known.pop(me_id, None)
    return known


def mutuals_preview(db: Session, me_id: int, member_ids: Iterable[int],
                    limit: int = PREVIEW_FACES) -> dict:
    """{"mutual_count", "mutuals": [...]} for the people you know among member_ids,
    the most recent conversation first."""
    members = {int(i) for i in member_ids if i is not None}
    known = _known_people(db, int(me_id))
    hits = [uid for uid in known if uid in members]
    hits.sort(key=lambda uid: (known[uid][0] is None, -(known[uid][0].timestamp() if known[uid][0] else 0)))
    users: Dict[int, User] = {}
    if hits:
        users = {int(u.id): u for u in db.query(User).filter(User.id.in_(hits), User.is_active == True).all()}  # noqa: E712
    hits = [uid for uid in hits if uid in users]
    faces: List[dict] = []
    for uid in hits[:limit]:
        u = users[uid]
        faces.append({
            "id": uid,
            "username": u.username,
            "name": known[uid][1] or u.full_name or u.username,
            "has_profile_picture": bool(getattr(u, "profile_picture_path", None)),
        })
    return {"mutual_count": len(hits), "mutuals": faces}
