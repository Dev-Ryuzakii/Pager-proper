"""Tables for the user-facing Drive and Docs.

Every item has an immutable string ID (a UUID) that never changes on rename or
move, so /drive/items/{id}, /drive/folders/{id} and /docs/{id} links survive a
refresh and can be shared. ``organization_id`` is the tenant boundary: it is set
from the creator's ``User.organization_id`` and never changes.

File bytes live in blob storage (see storage.py) under ``storage_key``. Content
writes never overwrite a blob; they add a new one and, for documents, a new
``DocumentVersion`` row, so an earlier save can be recovered.

This is separate from the superadmin "/admin/drive" archive of chat media and
meeting recordings, which keeps its own tables (media, meeting_recordings).
"""

import uuid

from sqlalchemy import (
    JSON, BigInteger, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text,
    UniqueConstraint,
)
from sqlalchemy.sql import func

from database_models import Base


def new_id() -> str:
    return str(uuid.uuid4())


ITEM_KINDS = ("folder", "file", "document")
ITEM_ROLES = ("viewer", "editor", "owner")
VISIBILITIES = ("private", "organization")
DOWNLOAD_STATUSES = ("pending", "approved", "rejected", "cancelled", "revoked")


class DriveItem(Base):
    __tablename__ = "drive_items"

    id = Column(String(36), primary_key=True, default=new_id)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    parent_id = Column(String(36), ForeignKey("drive_items.id"), nullable=True, index=True)
    kind = Column(String(16), nullable=False)  # folder / file / document
    name = Column(String(255), nullable=False)
    mime_type = Column(String(255), nullable=True)
    size_bytes = Column(BigInteger, nullable=False, default=0)
    storage_key = Column(String(512), nullable=True)  # current blob; null for folders
    sha256 = Column(String(64), nullable=True)
    # A decoy is a plausible stand-in document. Download policy is identical for
    # decoys and real items: nothing in the download path reads this flag.
    is_decoy = Column(Boolean, nullable=False, default=False)
    # Set on a user's copy of a chat attachment (media.media_id). Such copies
    # only show under Shared with me; see chat_files.py.
    source_media_id = Column(String(255), nullable=True, index=True)
    # private: owner + explicit shares (+ the organization account).
    # organization: every member of the organization can view.
    visibility = Column(String(16), nullable=False, default="private")
    current_version = Column(Integer, nullable=False, default=0)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    updated_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())
    deleted_at = Column(DateTime(timezone=True), nullable=True, index=True)
    deleted_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    # WOPI lock (one editor session holds it while a document is open).
    lock_id = Column(String(1024), nullable=True)
    lock_expires_at = Column(DateTime(timezone=True), nullable=True)
    lock_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)

    __table_args__ = (
        Index("ix_drive_items_org_parent", "organization_id", "parent_id"),
    )


class DriveItemPermission(Base):
    """An explicit share. Inherited by everything below a shared folder."""
    __tablename__ = "drive_item_permissions"

    id = Column(Integer, primary_key=True, index=True)
    item_id = Column(String(36), ForeignKey("drive_items.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(16), nullable=False, default="viewer")  # viewer / editor
    granted_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())

    __table_args__ = (UniqueConstraint("item_id", "user_id", name="uq_drive_item_permission"),)


class DocumentVersion(Base):
    __tablename__ = "drive_document_versions"

    id = Column(Integer, primary_key=True, index=True)
    item_id = Column(String(36), ForeignKey("drive_items.id", ondelete="CASCADE"), nullable=False, index=True)
    version = Column(Integer, nullable=False)
    storage_key = Column(String(512), nullable=False)
    size_bytes = Column(BigInteger, nullable=False, default=0)
    sha256 = Column(String(64), nullable=True)
    source = Column(String(16), nullable=False, default="upload")  # create / upload / editor / restore
    restored_from = Column(Integer, nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())

    __table_args__ = (UniqueConstraint("item_id", "version", name="uq_drive_document_version"),)


class EditorToken(Base):
    """Short-lived WOPI access token for one document and one user. Only the
    SHA-256 of the token is stored."""
    __tablename__ = "drive_editor_tokens"

    id = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    item_id = Column(String(36), ForeignKey("drive_items.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    can_write = Column(Boolean, nullable=False, default=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())


class DownloadRequest(Base):
    """A member asks the organization for a copy of an item. The organization
    account, or staff explicitly granted ``approve_downloads``, decides."""
    __tablename__ = "download_requests"

    id = Column(String(36), primary_key=True, default=new_id)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    requester_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    item_id = Column(String(36), ForeignKey("drive_items.id", ondelete="CASCADE"), nullable=False, index=True)
    reason = Column(Text, nullable=False)
    status = Column(String(16), nullable=False, default="pending", index=True)
    approver_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    decision_note = Column(Text, nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    # Approval is valid until this time; after it no new grant can be issued.
    expires_at = Column(DateTime(timezone=True), nullable=True)
    # What was approved: the exact blob, so later edits are not covered.
    approved_storage_key = Column(String(512), nullable=True)
    approved_version = Column(Integer, nullable=True)
    approved_name = Column(String(255), nullable=True)
    approved_mime_type = Column(String(255), nullable=True)
    # Append-only list of {at, actor_id, action, note}.
    history = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())


class DownloadGrant(Base):
    """Single-use, minutes-long ticket that lets the requester fetch the bytes
    an approved request covers. Only the SHA-256 of the token is stored."""
    __tablename__ = "drive_download_grants"

    id = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    request_id = Column(String(36), ForeignKey("download_requests.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    item_id = Column(String(36), ForeignKey("drive_items.id", ondelete="CASCADE"), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())


class DrivePermissionEvent(Base):
    """History of who was given, changed or lost access to an item.

    actor_id / target_id have no foreign keys so the history survives account
    deletion; names are copied for the same reason.
    """
    __tablename__ = "drive_permission_events"

    id = Column(Integer, primary_key=True, index=True)
    item_id = Column(String(36), ForeignKey("drive_items.id", ondelete="CASCADE"), nullable=False, index=True)
    action = Column(String(16), nullable=False)  # added / role_changed / removed / visibility
    actor_id = Column(Integer, nullable=True)
    actor_name = Column(String(255), nullable=True)
    target_id = Column(Integer, nullable=True)
    target_name = Column(String(255), nullable=True)
    old_role = Column(String(16), nullable=True)  # for visibility: old visibility
    new_role = Column(String(16), nullable=True)  # for visibility: new visibility
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), index=True)


class DrivePresence(Base):
    """Who has a document open right now. The editor page sends a heartbeat
    every 30 seconds; rows older than PRESENCE_TTL_SECONDS count as gone."""
    __tablename__ = "drive_presence"

    id = Column(Integer, primary_key=True, index=True)
    item_id = Column(String(36), ForeignKey("drive_items.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    read_only = Column(Boolean, nullable=False, default=False)
    seen_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), index=True)

    __table_args__ = (UniqueConstraint("item_id", "user_id", name="uq_drive_presence"),)
