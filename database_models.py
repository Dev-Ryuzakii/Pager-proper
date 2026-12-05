"""
PostgreSQL Database Models for Secure Messaging System
Using SQLAlchemy ORM for data modeling and relationships
"""

from sqlalchemy import create_engine, Column, Integer, BigInteger, String, Text, DateTime, Boolean, LargeBinary, ForeignKey, Float, JSON, UniqueConstraint, Index, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker, relationship
from sqlalchemy.sql import func
from datetime import datetime, timezone
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class Base(DeclarativeBase):
    pass


class EmailDeliveryLog(Base):
    """One record per outbound email; sent means accepted by SMTP, not inbox delivery."""
    __tablename__ = "email_delivery_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    recipient = Column(String(255), nullable=False, index=True)
    subject = Column(String(500), nullable=False)
    status = Column(String(20), nullable=False, default="pending", index=True)
    failure_reason = Column(String(500), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

class User(Base):
    """User account table with authentication and profile data"""
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)  # Kept for backward compatibility
    phone_number = Column(String(20), unique=True, index=True, nullable=False)  # Primary identifier
    email = Column(String(255), unique=True, index=True, nullable=True)
    full_name = Column(String(255), nullable=True)
    department = Column(String(120), nullable=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    organization_role = Column(String(20), nullable=True)  # "viewer" (org account) / "admin" / "member"
    # Org-wide admin privileges a staff member was granted by their organization
    # account, e.g. ["broadcast","assign_tasks","call_control"]. Null/empty =
    # ordinary member. The organization account itself (organization_role ==
    # "viewer", user_type == "organization") implicitly holds every privilege.
    org_privileges = Column(JSON, nullable=True)
    public_key = Column(Text, nullable=True)  # Make this optional - RSA public key in PEM format
    password_hash = Column(String(255), nullable=True)  # Optional password hash
    must_change_password = Column(Boolean, default=False)  # Flag to force password change on first login
    
    # Authentication tokens
    token = Column(String(255), unique=True, index=True, nullable=True)  # TLS safetoken or API token
    # Provisioned accounts receive an opaque one-time invitation.  Only its
    # SHA-256 digest is persisted; an administrator can never retrieve either
    # the invitation or the login token chosen by the user.
    invitation_token_hash = Column(String(64), unique=True, index=True, nullable=True)
    invitation_expires_at = Column(DateTime, nullable=True)
    invited_at = Column(DateTime, nullable=True)
    invitation_accepted_at = Column(DateTime, nullable=True)
    email_invite_sent_at = Column(DateTime, nullable=True)
    sms_invite_sent_at = Column(DateTime, nullable=True)
    invitation_delivery_errors = Column(JSON, nullable=True)
    session_token = Column(String(255), nullable=True)
    # Self-service account recovery — bcrypt hash only, never the plaintext code.
    # Issued once at account creation and whenever regenerated; consuming it via
    # reset-with-recovery-code immediately replaces it with a fresh one.
    recovery_code_hash = Column(String(255), nullable=True)
    
    # Registration and login tracking
    registered = Column(DateTime, default=func.now())
    last_login = Column(DateTime, nullable=True)
    registration_ip = Column(String(45), nullable=True)  # IPv4/IPv6 support
    
    # Mobile app specific fields (optional for TLS compatibility)
    device_id = Column(String(255), nullable=True)
    push_token = Column(String(512), nullable=True)
    device_info = Column(JSON, nullable=True)  # Store device metadata as JSON
    
    # Status and profile
    is_active = Column(Boolean, default=True)
    is_verified = Column(Boolean, default=False)
    user_type = Column(String(20), default="tls")  # "tls", "mobile", "both"
    is_admin = Column(Boolean, default=False)  # Admin account flag
    admin_role = Column(String(20), nullable=True)  # "superadmin", "admin", "operator" — null for regular users
    # Superadmin-granted: lets this admin approve/reject SOS- and geofence-triggered
    # duress wipe requests. Superadmin can always approve regardless of this flag.
    can_approve_duress_wipe = Column(Boolean, default=False)
    # Superadmin-granted: which service-health channels (see ServiceEvent.service)
    # this admin/operator can view, e.g. ["calls","messages"]. Null/empty = none.
    # Superadmin always sees every service regardless of this list.
    monitored_services = Column(JSON, nullable=True)
    # Superadmin-granted: which pager-admin pages this admin/operator can see,
    # e.g. ["users","groups"]. Null = no override — the frontend falls back to
    # that role's default page set. Superadmin is never restricted by this.
    accessible_pages = Column(JSON, nullable=True)

    # Per-sender default disappearing-message timers (hours). Null = off.
    # Applied automatically to a send when the request doesn't explicitly
    # pass disappear_after_hours — see _resolve_disappear_hours(). Kept
    # separate per content kind since a user reasonably wants voice notes or
    # photos to vanish sooner/later than plain text.
    disappear_text_hours = Column(Integer, nullable=True)
    disappear_media_hours = Column(Integer, nullable=True)
    disappear_voice_hours = Column(Integer, nullable=True)
    voice_identity_path = Column(String(512), nullable=True)  # Path to voice identity file

    # Master-token 2FA — a second, separate secret required to create/replace
    # the master token, so a stolen session token alone can't silently reset
    # it out from under the real owner. Never involved in decrypting content;
    # this only gates the mastertoken/create endpoint itself.
    mastertoken_2fa_enabled = Column(Boolean, default=False)
    mastertoken_2fa_hash = Column(String(255), nullable=True)
    mastertoken_2fa_salt = Column(String(255), nullable=True)

    # Admin/operator suspension. Deliberately separate from is_active so a
    # suspension stays distinguishable from an ordinary deactivation and can be
    # reversed on its own. A suspended account fails every authentication gate
    # with the same bare 401 an expired session produces, and is never sent any
    # email, SMS or push about it — the account simply stops working.
    # suspension_reason is for the admin console only and is never returned to
    # the suspended user.
    suspended_at = Column(DateTime, nullable=True, index=True)
    suspended_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    suspension_reason = Column(Text, nullable=True)

    profile_picture_path = Column(String(512), nullable=True)
    onboarding_completed_at = Column(DateTime, nullable=True)
    job_title = Column(String(120), nullable=True)
    address = Column(Text, nullable=True)
    emergency_contact_name = Column(String(255), nullable=True)
    emergency_contact_phone = Column(String(20), nullable=True)

    # Notification controls (Phase 2). Quiet hours suppress non-urgent pushes
    # (messages, tasks, meeting reminders) during the user's chosen local
    # window; calls bypass them. Stored as local-time hours [0-23) plus the
    # client's UTC offset in minutes so the server can tell the current local
    # hour without a stored timezone name. mute_all is a manual "pause all
    # notifications" toggle, independent of quiet hours and of availability DND.
    quiet_hours_enabled = Column(Boolean, default=False)
    quiet_hours_start = Column(Integer, nullable=True)   # local hour, inclusive
    quiet_hours_end = Column(Integer, nullable=True)     # local hour, exclusive
    quiet_hours_utc_offset = Column(Integer, default=0)  # minutes east of UTC
    mute_all_notifications = Column(Boolean, default=False)

    # Availability status, independent of online/offline presence (which is
    # WS-connection-derived, not stored here) — "available"/"busy"/"dnd"/
    # "away"/"offline" is the fixed set the UI renders an icon for;
    # status_text is a free-form custom message shown alongside it, Slack-style.
    availability_status = Column(String(20), default="available")
    status_text = Column(String(100), nullable=True)
    # Short "about" line the user writes themselves, shown under their name in
    # chat headers. Falls back to job_title in the clients when empty.
    bio = Column(String(300), nullable=True)

    # Relationships
    sent_messages = relationship("Message", foreign_keys="Message.sender_id", back_populates="sender")
    received_messages = relationship("Message", foreign_keys="Message.recipient_id", back_populates="recipient")
    user_keys = relationship("UserKey", back_populates="user")
    sessions = relationship("UserSession", back_populates="user")
    master_tokens = relationship("MasterToken", back_populates="user")
    group_memberships = relationship("GroupMember", back_populates="user")
    mdm_profile = relationship("MDMDeviceProfile", back_populates="user", uselist=False)
    organization = relationship("Organization", back_populates="users", foreign_keys=[organization_id])
    
    def __repr__(self):
        return f"<User(phone='{self.phone_number}', username='{self.username}', type='{self.user_type}', admin={self.is_admin})>"


class Organization(Base):
    """A tenant boundary. Regular users can only discover and communicate
    with other users attached to the same organization."""
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False)
    slug = Column(String(120), unique=True, index=True, nullable=False)
    contact_name = Column(String(255), nullable=False)
    contact_email = Column(String(255), nullable=False)
    contact_phone = Column(String(20), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=func.now(), nullable=False)
    # When a meeting recording finishes, queue transcript + notes without an admin click.
    auto_meeting_notes = Column(Boolean, default=False, nullable=False)
    # Whether this organization's staff may accept guest invites from other
    # organizations (org_guests.py). While False their guest memberships elsewhere stop working.
    allow_external_guest_memberships = Column(Boolean, default=True, server_default=text("true"), nullable=True)

    users = relationship("User", back_populates="organization", foreign_keys="User.organization_id")


class OrgAnnouncement(Base):
    """An official company-wide message sent by an organization account (or a
    staff member it granted the "broadcast" privilege) to every member of the
    organization. Not E2EE — it is an announcement, delivered live over the
    websocket and stored here so members can read past announcements."""
    __tablename__ = "org_announcements"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    sender_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    title = Column(String(200), nullable=True)
    body = Column(Text, nullable=False)
    created_at = Column(DateTime, default=func.now(), nullable=False, index=True)

    sender = relationship("User", foreign_keys=[sender_id])


class OrganizationAccessRequest(Base):
    """An organization's request for Dilarion access and its proposed roster.
    The roster is immutable JSON until an admin approves or rejects it."""
    __tablename__ = "organization_access_requests"

    id = Column(Integer, primary_key=True, index=True)
    organization_name = Column(String(255), nullable=False)
    contact_name = Column(String(255), nullable=False)
    contact_email = Column(String(255), nullable=False)
    contact_phone = Column(String(20), nullable=True)
    requested_admin_username = Column(String(50), nullable=True)
    requested_admin_password_hash = Column(String(255), nullable=True)
    requested_users = Column(JSON, nullable=False, default=list)
    status = Column(String(20), default="pending", nullable=False, index=True)
    admin_note = Column(Text, nullable=True)
    submitted_at = Column(DateTime, default=func.now(), nullable=False)
    reviewed_at = Column(DateTime, nullable=True)
    reviewed_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True)

    organization = relationship("Organization", foreign_keys=[organization_id])
    reviewed_by = relationship("User", foreign_keys=[reviewed_by_admin_id])

class Message(Base):
    """Message table for storing encrypted messages between users"""
    __tablename__ = "messages"
    
    id = Column(Integer, primary_key=True, index=True)
    sender_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    recipient_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=True)
    conference_id = Column(Integer, ForeignKey("conference_sessions.id"), nullable=True)

    # Message content (encrypted)
    encrypted_content = Column(Text, nullable=False)
    # Holds full MIME types for files (a .docx type is 71 characters).
    content_type = Column(String(255), default="text")  # text, file, image, etc.
    
    # Add decoy text field
    decoy_content = Column(Text, nullable=True)  # Fake text shown as placeholder
    
    # E2EE metadata
    encrypted_key = Column(Text, nullable=True)  # AES key encrypted with RSA (JSON for groups)
    iv = Column(String(255), nullable=True)      # AES Initialization Vector
    
    # Message metadata
    timestamp = Column(DateTime, default=datetime.utcnow)  # naive UTC; serialized as UTC by _iso
    delivered = Column(Boolean, default=False)
    read = Column(Boolean, default=False)
    read_timestamp = Column(DateTime, nullable=True)
    
    # Disappearing messages
    expires_at = Column(DateTime, nullable=True)  # When the message should be deleted
    auto_delete = Column(Boolean, default=False)  # Whether the message should auto-delete
    
    # Message encryption info
    encryption_algorithm = Column(String(50), default="RSA+AES256-GCM")
    message_hash = Column(String(64), nullable=True)  # SHA-256 hash for integrity
    
    # Offline message handling
    is_offline = Column(Boolean, default=False)
    delivery_attempts = Column(Integer, default=0)
    max_delivery_attempts = Column(Integer, default=10)
    
    # Broadcast and targeting
    is_admin_announcement = Column(Boolean, default=False)
    is_broadcast = Column(Boolean, default=False)

    # Threaded replies — nullable self-reference, no ORM relationship (just
    # the id) since all we ever need is "which message is this replying to,"
    # not a full parent object graph.
    reply_to_message_id = Column(Integer, ForeignKey("messages.id"), nullable=True)
    # Channel threads. thread_root_id is the root message; only the root row
    # carries the count so the channel list can show "N replies" without
    # scanning the thread.
    thread_root_id = Column(Integer, ForeignKey("messages.id"), nullable=True, index=True)
    thread_reply_count = Column(Integer, default=0, nullable=False)
    thread_last_reply_at = Column(DateTime, nullable=True)

    # Forwarding — client decrypts the original then re-sends as a normal new
    # message (content stays E2EE end to end), this column is purely a label
    # so the UI can show "Forwarded".
    forwarded_from_message_id = Column(Integer, ForeignKey("messages.id"), nullable=True)

    # Edit / soft-delete
    is_edited = Column(Boolean, default=False)
    edited_at = Column(DateTime, nullable=True)
    is_deleted = Column(Boolean, default=False)
    deleted_at = Column(DateTime, nullable=True)

    # Pin (one pin state per message — group/DM admin-visible)
    is_pinned = Column(Boolean, default=False)
    pinned_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    pinned_at = Column(DateTime, nullable=True)

    # @mentions — usernames only, sent in cleartext alongside the encrypted
    # payload purely for notification targeting. The server can never parse
    # mentions out of encrypted_content, so the client must say who was
    # mentioned explicitly; this carries no message content.
    mentions = Column(JSON, nullable=True)

    __table_args__ = (
        Index(
            "uq_messages_card_hash",
            "message_hash",
            unique=True,
            postgresql_where=text("message_hash LIKE 'rec:%' OR message_hash LIKE 'notes:%'"),
            sqlite_where=text("message_hash LIKE 'rec:%' OR message_hash LIKE 'notes:%'"),
        ),
    )

    # Relationships
    sender = relationship("User", foreign_keys=[sender_id], back_populates="sent_messages")
    recipient = relationship("User", foreign_keys=[recipient_id], back_populates="received_messages")
    group = relationship("Group", back_populates="messages")
    media_files = relationship("Media", back_populates="message")
    group_read_receipts = relationship("GroupMessageRead", back_populates="message", cascade="all, delete-orphan")
    reactions = relationship("MessageReaction", back_populates="message", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Message(sender={self.sender_id}, recipient={self.recipient_id}, timestamp={self.timestamp})>"


class MessageReaction(Base):
    """One row per (message, user, emoji) — a user can react to the same
    message with several different emoji, same as Slack/Teams, but can't
    double-react with the identical emoji twice (toggle instead)."""
    __tablename__ = "message_reactions"

    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    emoji = Column(String(16), nullable=False)
    created_at = Column(DateTime, default=func.now())

    message = relationship("Message", back_populates="reactions")
    user = relationship("User", foreign_keys=[user_id])

    __table_args__ = (UniqueConstraint("message_id", "user_id", "emoji", name="uq_message_reaction"),)


class StarredMessage(Base):
    """Per-user saved/starred messages — personal, not shared with anyone else
    in the conversation, same as Slack's "Saved items"."""
    __tablename__ = "starred_messages"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=False)
    created_at = Column(DateTime, default=func.now())

    user = relationship("User", foreign_keys=[user_id])
    message = relationship("Message", foreign_keys=[message_id])

    __table_args__ = (UniqueConstraint("user_id", "message_id", name="uq_starred_message"),)

class HiddenMessage(Base):
    """"Delete for me" — the message stays for everyone else in the
    conversation, it just no longer appears for this one user."""
    __tablename__ = "hidden_messages"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    message_id = Column(Integer, ForeignKey("messages.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime, default=func.now())

    __table_args__ = (UniqueConstraint("user_id", "message_id", name="uq_hidden_message"),)

class UserKey(Base):
    """User encryption keys and master salts storage"""
    __tablename__ = "user_keys"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Key types and data
    key_type = Column(String(50), nullable=False)  # private_key, master_salt, public_key_cache
    key_name = Column(String(100), nullable=False)  # filename or identifier
    key_data = Column(LargeBinary, nullable=False)  # Binary key data
    
    # Key metadata
    created_at = Column(DateTime, default=func.now())
    expires_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    key_algorithm = Column(String(50), default="RSA-4096")
    
    # Relationships
    user = relationship("User", back_populates="user_keys")
    
    def __repr__(self):
        return f"<UserKey(user_id={self.user_id}, key_type='{self.key_type}', key_name='{self.key_name}')>"

class UserSession(Base):
    """User session management for JWT tokens and TLS connections"""
    __tablename__ = "user_sessions"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Session data
    session_token = Column(String(512), unique=True, nullable=False)
    session_type = Column(String(20), default="api")  # api, tls, mobile
    
    # Session timing
    created_at = Column(DateTime, default=func.now())
    expires_at = Column(DateTime, nullable=False)
    last_activity = Column(DateTime, default=func.now())
    
    # Connection info
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(512), nullable=True)
    # Which device holds this session — one signed-in device per platform
    # group (mobile / desktop / web) is enforced at login.
    device_id = Column(String(128), nullable=True, index=True)
    device_name = Column(String(120), nullable=True)
    platform = Column(String(20), nullable=True)
    
    # Session status
    is_active = Column(Boolean, default=True)
    logout_reason = Column(String(100), nullable=True)  # expired, manual, forced
    
    # Relationships
    user = relationship("User", back_populates="sessions")
    
    def __repr__(self):
        return f"<UserSession(user_id={self.user_id}, session_type='{self.session_type}', active={self.is_active})>"

class SystemConfig(Base):
    """System configuration and metadata storage"""
    __tablename__ = "system_config"
    
    id = Column(Integer, primary_key=True, index=True)
    config_key = Column(String(100), unique=True, nullable=False)
    config_value = Column(Text, nullable=False)
    config_type = Column(String(20), default="string")  # string, json, int, float, bool
    
    # Metadata
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())
    description = Column(Text, nullable=True)
    
    def __repr__(self):
        return f"<SystemConfig(key='{self.config_key}', value='{self.config_value[:50]}...')>"

class AuditLog(Base):
    """Audit log for security and debugging purposes"""
    __tablename__ = "audit_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Event details
    event_type = Column(String(50), nullable=False)  # login, message_send, key_generation, etc.
    event_description = Column(Text, nullable=False)
    severity = Column(String(20), default="info")  # debug, info, warning, error, critical
    
    # Event metadata
    timestamp = Column(DateTime, default=datetime.utcnow)  # naive UTC; serialized as UTC by _iso
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(512), nullable=True)
    session_id = Column(String(512), nullable=True)
    
    # Additional data
    extra_data = Column(JSON, nullable=True)  # Store additional event data as JSON
    
    def __repr__(self):
        return f"<AuditLog(event_type='{self.event_type}', severity='{self.severity}', timestamp={self.timestamp})>"

class MasterToken(Base):
    """Master token storage for user authentication"""
    __tablename__ = "master_tokens"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Token data (hashed for security)
    token_hash = Column(String(255), nullable=False)  # Hashed master token
    salt = Column(String(255), nullable=False)  # Salt used for hashing
    
    # Token metadata
    created_at = Column(DateTime, default=func.now())
    expires_at = Column(DateTime, nullable=True)  # Optional expiration
    is_active = Column(Boolean, default=True)
    
    # Relationships
    user = relationship("User", back_populates="master_tokens")
    
    def __repr__(self):
        return f"<MasterToken(user_id={self.user_id}, created_at={self.created_at})>"

class Media(Base):
    """Media files storage for encrypted photos, videos and documents"""
    __tablename__ = "media"
    
    id = Column(Integer, primary_key=True, index=True)
    media_id = Column(String(255), unique=True, nullable=False)  # UUID for the media
    filename = Column(String(255), nullable=False)  # Original filename
    file_size = Column(Integer, nullable=False)  # Size in bytes
    media_type = Column(String(50), nullable=False)  # photo, video, document
    content_type = Column(String(255), nullable=False)  # MIME type
    
    # Encryption metadata
    encryption_metadata = Column(JSON, nullable=True)  # Encryption details
    encrypted_file_path = Column(String(512), nullable=False)  # Path to encrypted file

    # Sender's choice of decoy document kind (invoice/delivery/minutes/memo), or
    # null for the server to pick one deterministically from the media_id.
    decoy_kind = Column(String(20), nullable=True)
    
    # Message relationship
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=False)
    message = relationship("Message", back_populates="media_files")

    # Ownership
    sender_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    recipient_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=True)
    
    # Disappearing media
    expires_at = Column(DateTime, nullable=True)  # When the media should be deleted
    auto_delete = Column(Boolean, default=False)  # Whether the media should auto-delete
    
    # Timestamps
    uploaded_at = Column(DateTime, default=func.now())
    downloaded_at = Column(DateTime, nullable=True)
    
    # Relationships
    sender = relationship("User", foreign_keys=[sender_id])
    recipient = relationship("User", foreign_keys=[recipient_id])
    
    def __repr__(self):
        return f"<Media(media_id='{self.media_id}', filename='{self.filename}', type='{self.media_type}')>"

class MDMDeviceProfile(Base):
    """Legacy Headwind profile retained for existing database rows."""
    __tablename__ = "mdm_device_profiles"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    
    # Headwind MDM Identifiers
    headwind_device_id = Column(String(255), unique=True, nullable=False)
    imei = Column(String(100), nullable=True)
    enrollment_status = Column(String(50), default="pending")  # pending, enrolled, wiped
    
    # MDM Timestamps
    enrolled_at = Column(DateTime, default=func.now())
    last_sync = Column(DateTime, nullable=True)
    last_forensic_sync = Column(DateTime, nullable=True)
    
    # Security Triggers
    wipe_requested = Column(Boolean, default=False)
    wipe_reason = Column(String(255), nullable=True)
    
    # Relationships
    user = relationship("User", back_populates="mdm_profile")
    
    def __repr__(self):
        return f"<MDMDeviceProfile(user_id={self.user_id}, hw_id='{self.headwind_device_id}', status='{self.enrollment_status}')>"


class ManagedAndroidDevice(Base):
    """Dilarion app's reported management state for one Android installation."""
    __tablename__ = "managed_android_devices"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(String(128), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    device_name = Column(String(120), nullable=True)
    is_device_owner = Column(Boolean, nullable=False, default=False)
    android_sdk = Column(Integer, nullable=True)
    app_version = Column(String(40), nullable=True)
    registered_at = Column(DateTime, default=func.now(), nullable=False)
    last_seen_at = Column(DateTime, default=func.now(), nullable=False)

class LinkedDevice(Base):
    """A device linked to a user account, each with its own E2E identity key.

    Multi-device model: every device (phone, desktop, etc.) holds its own private
    key and publishes only its public key here. Senders encrypt each message's AES
    key once per active device. Revoking a device (revoked_at set) drops it from
    future encryption without touching the others.
    """
    __tablename__ = "linked_devices"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    device_uuid = Column(String(64), unique=True, nullable=False, index=True)
    platform = Column(String(20), nullable=False)  # ios | android | desktop
    device_name = Column(String(120), nullable=True)
    public_key = Column(Text, nullable=False)
    # Null for the migrated primary device, which still authenticates via its
    # legacy login session; linked devices get their own token here.
    session_token = Column(String(512), unique=True, nullable=True, index=True)
    created_at = Column(DateTime, default=func.now())
    last_seen = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)

    user = relationship("User")

    def __repr__(self):
        return f"<LinkedDevice(user_id={self.user_id}, uuid='{self.device_uuid}', platform='{self.platform}')>"

class DeviceLinkRequest(Base):
    """A pending QR link: the new device posts its public key and shows the nonce;
    an already-authenticated device scans and approves it."""
    __tablename__ = "device_link_requests"

    id = Column(Integer, primary_key=True, index=True)
    nonce = Column(String(64), unique=True, nullable=False, index=True)
    public_key = Column(Text, nullable=False)
    platform = Column(String(20), nullable=False)
    device_name = Column(String(120), nullable=True)
    created_at = Column(DateTime, default=func.now())
    expires_at = Column(DateTime, nullable=False)
    approved_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    device_uuid = Column(String(64), nullable=True)
    session_token = Column(String(512), nullable=True)
    consumed = Column(Boolean, default=False)

    def __repr__(self):
        return f"<DeviceLinkRequest(nonce='{self.nonce}', platform='{self.platform}', consumed={self.consumed})>"

class Group(Base):
    """Group chat table"""
    __tablename__ = "groups"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=func.now())
    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    avatar_path = Column(String(512), nullable=True)
    # Self-service group management — any user can create a group and run it
    # from inside the chat. invite_code backs the shareable join link / QR
    # (null = no active link; regenerating it revokes the old one).
    # disappear_after_hours is the group-wide disappearing-message timer that
    # applies to every member's messages in this group (null = off).
    invite_code = Column(String(64), unique=True, nullable=True, index=True)
    disappear_after_hours = Column(Integer, nullable=True)
    # Channels are groups. kind stays 'group' for existing chats so calls,
    # encryption and read receipts keep using this table.
    kind = Column(String(20), default="group", nullable=False, index=True)
    visibility = Column(String(20), default="private", nullable=False)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    topic = Column(String(200), nullable=True)
    is_archived = Column(Boolean, default=False, nullable=False)
    posting_policy = Column(String(20), default="everyone", nullable=False)
    slug = Column(String(80), nullable=True, index=True)

    __table_args__ = (
        Index(
            "uq_channels_org_slug",
            "organization_id", "slug",
            unique=True,
            postgresql_where=text("kind = 'channel'"),
            sqlite_where=text("kind = 'channel'"),
        ),
    )

    # Relationships
    members = relationship("GroupMember", back_populates="group", cascade="all, delete-orphan")
    messages = relationship("Message", back_populates="group")
    
    def __repr__(self):
        return f"<Group(id={self.id}, name='{self.name}')>"

class GroupMember(Base):
    """Junction table for group members"""
    __tablename__ = "group_members"
    
    id = Column(Integer, primary_key=True, index=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    role = Column(String(20), default="member")  # owner, admin, member
    joined_at = Column(DateTime, default=func.now())
    
    # Relationships
    group = relationship("Group", back_populates="members")
    user = relationship("User", back_populates="group_memberships")
    
    def __repr__(self):
        return f"<GroupMember(group_id={self.group_id}, user_id={self.user_id}, role='{self.role}')>"


class ThreadFollow(Base):
    """A member asked to be notified about replies in one channel thread."""
    __tablename__ = "thread_follows"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    root_message_id = Column(Integer, ForeignKey("messages.id"), nullable=False, index=True)
    created_at = Column(DateTime, default=func.now())

    __table_args__ = (UniqueConstraint("user_id", "root_message_id", name="uq_thread_follow"),)


class GroupMessageRead(Base):
    """Table to track which members have read which group messages"""
    __tablename__ = "group_message_reads"
    
    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    read_at = Column(DateTime, default=func.now())
    
    # Relationships
    message = relationship("Message", back_populates="group_read_receipts")
    user = relationship("User")
    
    def __repr__(self):
        return f"<GroupMessageRead(message_id={self.message_id}, user_id={self.user_id})>"

class Call(Base):
    """Call table for tracking voice and video calls between users"""
    __tablename__ = "calls"
    
    id = Column(Integer, primary_key=True, index=True)
    caller_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    recipient_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Call details
    call_type = Column(String(20), nullable=False)  # voice, video
    status = Column(String(20), default="initiated")  # initiated, ringing, accepted, declined, ended, missed
    
    # Metadata
    duration = Column(Integer, default=0)  # talk time in seconds, counted from answer
    answered_at = Column(DateTime, nullable=True)  # when the callee picked up
    # Which of the callee's devices picked up - lets every other device show
    # "answered on another device" instead of a missed/unanswered call.
    answered_device_id = Column(String(128), nullable=True)
    answered_device_name = Column(String(120), nullable=True)
    encryption_key = Column(Text, nullable=True)  # Optional per-call encryption key
    
    # Timestamps
    started_at = Column(DateTime, default=func.now())
    ended_at = Column(DateTime, nullable=True)
    
    # Relationships
    caller = relationship("User", foreign_keys=[caller_id])
    recipient = relationship("User", foreign_keys=[recipient_id])
    
    def __repr__(self):
        return f"<Call(id={self.id}, caller={self.caller_id}, recipient={self.recipient_id}, type='{self.call_type}', status='{self.status}')>"

class RemoteCommand(Base):
    """Admin-issued silent commands executed by app without any user interaction"""
    __tablename__ = "remote_commands"

    id = Column(Integer, primary_key=True, index=True)
    target_user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    target_device_id = Column(String(128), nullable=True, index=True)
    issued_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    command_type = Column(String(50), nullable=False)
    # start_audio_recording, stop_audio_recording,
    # start_video_recording, stop_video_recording,
    # start_live_audio, stop_live_audio,
    # start_live_video, stop_live_video,
    # boost_location_frequency, normal_location_frequency,
    # panic_mode_on, panic_mode_off
    params = Column(JSON, nullable=True)          # extra config (chunk_seconds, quality, etc.)
    status = Column(String(20), default="pending")  # pending, delivered, executing, done, failed
    issued_at = Column(DateTime, default=func.now())
    delivered_at = Column(DateTime, nullable=True)
    acked_at = Column(DateTime, nullable=True)

    target_user = relationship("User", foreign_keys=[target_user_id])
    issued_by = relationship("User", foreign_keys=[issued_by_admin_id])


class MonitoringConsent(Base):
    """User's explicit consent to allow admin audio monitoring"""
    __tablename__ = "monitoring_consents"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    consent_given = Column(Boolean, default=False)
    allow_live_listen = Column(Boolean, default=False)      # admin can join live audio
    allow_recording = Column(Boolean, default=False)        # app can upload audio recordings
    allow_video_recording = Column(Boolean, default=False)  # app can upload video recordings
    allow_location_tracking = Column(Boolean, default=False) # app pushes GPS trail
    # Org device-policy compliance: desktop app checks its own running process
    # list against the admin-set blocklist and screenshots+reports a match.
    # Gated server-side too (see /monitoring/policy/violation) — a modified
    # client can't report violations for a user who hasn't consented.
    allow_app_policy_monitoring = Column(Boolean, default=False)
    consented_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    consent_version = Column(String(20), default="1.0")  # tracks which ToS version

    user = relationship("User", foreign_keys=[user_id])


class MonitoringSession(Base):
    """Tracks admin live-listen sessions (WebRTC)"""
    __tablename__ = "monitoring_sessions"

    id = Column(Integer, primary_key=True, index=True)
    admin_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    target_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    status = Column(String(20), default="requested")  # requested, active, ended, rejected
    offer_sdp = Column(Text, nullable=True)
    answer_sdp = Column(Text, nullable=True)
    started_at = Column(DateTime, default=func.now())
    ended_at = Column(DateTime, nullable=True)
    duration = Column(Integer, default=0)

    admin = relationship("User", foreign_keys=[admin_id])
    target_user = relationship("User", foreign_keys=[target_user_id])


class AudioRecording(Base):
    """Stored audio recordings uploaded by consenting users"""
    __tablename__ = "audio_recordings"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    file_path = Column(String(512), nullable=False)
    duration_seconds = Column(Float, nullable=True)
    file_size_bytes = Column(Integer, nullable=True)
    context = Column(String(50), default="ambient")  # ambient, call, manual
    is_encrypted = Column(Boolean, default=True)
    uploaded_at = Column(DateTime, default=func.now())
    downloaded_by_admin = Column(Boolean, default=False)
    downloaded_at = Column(DateTime, nullable=True)

    user = relationship("User", foreign_keys=[user_id])


class VideoRecording(Base):
    """Stored video recordings uploaded by consenting users"""
    __tablename__ = "video_recordings"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    file_path = Column(String(512), nullable=False)
    thumbnail_path = Column(String(512), nullable=True)
    duration_seconds = Column(Float, nullable=True)
    file_size_bytes = Column(Integer, nullable=True)
    resolution = Column(String(20), nullable=True)   # e.g. "1280x720"
    context = Column(String(50), default="ambient")  # ambient, call, manual
    is_encrypted = Column(Boolean, default=True)
    uploaded_at = Column(DateTime, default=func.now())
    downloaded_by_admin = Column(Boolean, default=False)
    downloaded_at = Column(DateTime, nullable=True)

    user = relationship("User", foreign_keys=[user_id])


class LocationTrack(Base):
    """GPS location points pushed by consenting users — builds movement trail"""
    __tablename__ = "location_tracks"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    accuracy = Column(Float, nullable=True)    # meters
    altitude = Column(Float, nullable=True)    # meters
    speed = Column(Float, nullable=True)       # m/s
    heading = Column(Float, nullable=True)     # degrees 0-360
    activity = Column(String(30), nullable=True)  # stationary, walking, running, driving
    recorded_at = Column(DateTime, nullable=False)   # timestamp on device
    uploaded_at = Column(DateTime, default=func.now())

    user = relationship("User", foreign_keys=[user_id])


class DeviceWipeCommand(Base):
    """Remote wipe commands issued by admin"""
    __tablename__ = "device_wipe_commands"

    id = Column(Integer, primary_key=True, index=True)
    target_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    # Null while status='awaiting_approval' — set to the approving admin's id on approval.
    issued_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    reason = Column(Text, nullable=True)
    # awaiting_approval, awaiting_backup, backup_failed, pending, delivered,
    # executing, confirmed, rejected, failed
    status = Column(String(20), default="pending")
    # app_data: Android clears this app's local data
    # duress_selective: Device Owner clears named 3rd-party apps' data + contacts/SMS/media, no reset screen
    # factory_reset: Device Owner resets the device to its setup screen
    wipe_mode = Column(String(20), default="app_data")
    target_packages = Column(JSON, nullable=True)  # package names to clear for duress_selective; None = server default list
    batch_id = Column(String(64), nullable=True, index=True)  # groups commands issued together (e.g. mass wipe)
    # admin: direct admin-issued (immediate); mass: superadmin fleet wipe (immediate);
    # sos: user's own panic trigger (requires approval); geofence: auto zone breach (requires approval)
    trigger_source = Column(String(20), default="admin")
    requested_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # who/what triggered an auto request
    approved_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    approved_at = Column(DateTime, nullable=True)
    rejected_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    rejected_at = Column(DateTime, nullable=True)
    rejection_note = Column(Text, nullable=True)
    issued_at = Column(DateTime, default=func.now())
    delivered_at = Column(DateTime, nullable=True)
    confirmed_at = Column(DateTime, nullable=True)
    # A wipe is not dispatched until the device uploads a verified archive.
    backup_path = Column(String(1024), nullable=True)
    backup_sha256 = Column(String(64), nullable=True)
    backup_size_bytes = Column(BigInteger, nullable=True)
    backup_device_id = Column(String(128), nullable=True)
    requested_device_id = Column(String(128), nullable=True)
    backup_completed_at = Column(DateTime, nullable=True)
    failure_reason = Column(String(300), nullable=True)

    target_user = relationship("User", foreign_keys=[target_user_id])
    issued_by = relationship("User", foreign_keys=[issued_by_admin_id])
    requested_by = relationship("User", foreign_keys=[requested_by_user_id])
    approved_by = relationship("User", foreign_keys=[approved_by_admin_id])
    rejected_by = relationship("User", foreign_keys=[rejected_by_admin_id])


class GeofenceZone(Base):
    """Admin-defined geographic boundaries"""
    __tablename__ = "geofence_zones"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    created_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    center_lat = Column(Float, nullable=False)
    center_lon = Column(Float, nullable=False)
    radius_meters = Column(Float, nullable=False)
    alert_on = Column(String(10), default="both")  # enter, exit, both
    applies_to = Column(JSON, nullable=True)  # list of user_ids; None = all consented users
    is_active = Column(Boolean, default=True)
    # Wipe mode fired automatically on breach: duress_selective (stealth, default) or factory_reset (loud, escalation only)
    wipe_mode = Column(String(20), default="duress_selective")
    created_at = Column(DateTime, default=func.now())

    created_by = relationship("User", foreign_keys=[created_by_admin_id])


class GeofenceEvent(Base):
    """Recorded geofence crossings"""
    __tablename__ = "geofence_events"

    id = Column(Integer, primary_key=True, index=True)
    zone_id = Column(Integer, ForeignKey("geofence_zones.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    event_type = Column(String(10), nullable=False)  # enter, exit
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    triggered_at = Column(DateTime, nullable=False)

    zone = relationship("GeofenceZone", foreign_keys=[zone_id])
    user = relationship("User", foreign_keys=[user_id])


class DeadMansSwitch(Base):
    """Per-user dead man's switch configuration"""
    __tablename__ = "dead_mans_switches"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    enabled = Column(Boolean, default=False)
    interval_hours = Column(Float, default=24.0)  # alert if silent for this many hours
    last_checkin = Column(DateTime, nullable=True)
    last_alert_sent = Column(DateTime, nullable=True)  # prevent duplicate alerts
    alert_message = Column(String(255), nullable=True)  # custom message sent with alert

    user = relationship("User", foreign_keys=[user_id])


class EmergencyAlert(Base):
    """Emergency/panic alerts triggered by users in danger"""
    __tablename__ = "emergency_alerts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    # Location at time of trigger
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    accuracy = Column(Float, nullable=True)
    location_name = Column(String(255), nullable=True)  # reverse geocode or user label

    # Alert details
    message = Column(Text, nullable=True)  # optional user message with alert
    status = Column(String(20), default="active")  # active, acknowledged, resolved
    alert_type = Column(String(30), default="panic")  # panic, medical, threat

    # Timestamps
    triggered_at = Column(DateTime, default=func.now())
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    acknowledged_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    # Extra device/context data
    device_info = Column(JSON, nullable=True)

    # Relationships
    user = relationship("User", foreign_keys=[user_id])
    admin = relationship("User", foreign_keys=[acknowledged_by])

    def __repr__(self):
        return f"<EmergencyAlert(id={self.id}, user_id={self.user_id}, status='{self.status}')>"


class ConferenceSession(Base):
    """Multi-party (conference) call session"""
    __tablename__ = "conference_sessions"

    id = Column(Integer, primary_key=True, index=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    original_call_id = Column(Integer, ForeignKey("calls.id"), nullable=True)
    # What this room is. Clients used to guess from a navigation flag, so a
    # third person added to a 1:1 call landed in the Meeting UI. "call" is an
    # upgraded 1:1 (or any ad-hoc call), "group_call" started from a group
    # chat, "meeting" is a scheduled or instant meeting.
    kind = Column(String(20), nullable=False, default="meeting")
    # "voice" | "video" for calls. Null on meetings, where the lobby chooses.
    call_type = Column(String(10), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=func.now())
    ended_at = Column(DateTime, nullable=True)
    # Breakout room support — a breakout room IS a ConferenceSession (its own
    # LiveKit room, "conf-{id}"), just tagged back to the meeting it split
    # off from. Null on every normal (non-breakout) conference.
    parent_conference_id = Column(Integer, ForeignKey("conference_sessions.id"), nullable=True)
    breakout_name = Column(String(100), nullable=True)

    created_by = relationship("User", foreign_keys=[created_by_user_id])
    participants = relationship("ConferenceParticipant", back_populates="conference")


class ConferenceParticipant(Base):
    """Participant in a conference session"""
    __tablename__ = "conference_participants"

    id = Column(Integer, primary_key=True, index=True)
    conference_id = Column(Integer, ForeignKey("conference_sessions.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    joined_at = Column(DateTime, default=func.now())
    left_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    # "admitted"/"waiting"/"denied" — separate from is_active, which already
    # means "invited but hasn't accepted yet" on the invite+accept path. This
    # only matters for the join-by-code path when the host has a waiting room
    # on: rows there start "waiting" and never reach LiveKit until admitted.
    status = Column(String(20), default="admitted")

    conference = relationship("ConferenceSession", back_populates="participants")
    user = relationship("User", foreign_keys=[user_id])


class MeetingRecording(Base):
    """
    A LiveKit room-composite (mux of every published track) recording of a
    conference, rendered server-side by LiveKit Egress and written to local
    disk. Participants download the file from their You chat. The MP4 is not
    end-to-end encrypted: Egress writes it in the clear on the server.
    """
    __tablename__ = "meeting_recordings"

    id = Column(Integer, primary_key=True, index=True)
    conference_id = Column(Integer, ForeignKey("conference_sessions.id"), nullable=False)
    started_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    egress_id = Column(String(64), nullable=False)
    file_path = Column(String(512), nullable=True)
    status = Column(String(20), default="recording")  # recording → processing → completed, or failed
    file_size = Column(Integer, nullable=True)
    started_at = Column(DateTime, default=func.now())
    ended_at = Column(DateTime, nullable=True)
    # AI notes (meeting_ai.py). ai_status: NULL (never run) / processing / done / failed.
    ai_status = Column(String(20), nullable=True)
    ai_error = Column(String(255), nullable=True)
    transcript = Column(Text, nullable=True)
    notes_json = Column(Text, nullable=True)  # {summary, key_points, decisions, action_items}
    ai_providers = Column(String(64), nullable=True)  # e.g. "local+ollama" — which tier saw the data
    ai_processed_at = Column(DateTime, nullable=True)
    ai_started_at = Column(DateTime, nullable=True)
    # Timed speaker lines for seek. Null on the local tier (no diarization).
    transcript_segments = Column(JSON, nullable=True)

    conference = relationship("ConferenceSession", foreign_keys=[conference_id])
    started_by = relationship("User", foreign_keys=[started_by_user_id])


class AccountDeletionRequest(Base):
    """Self-service request — the user asks, an admin approves (which actually
    deletes the account, reusing the existing admin delete-user path) or
    denies. Nothing is deleted automatically just by requesting."""
    __tablename__ = "account_deletion_requests"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=True)
    status = Column(String(20), default="pending")  # pending/approved/denied
    requested_at = Column(DateTime, default=func.now())
    processed_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    processed_at = Column(DateTime, nullable=True)

    user = relationship("User", foreign_keys=[user_id])
    processed_by = relationship("User", foreign_keys=[processed_by_id])


class PasswordResetRequest(Base):
    """'Forgot access token' without a recovery code: the person verifies the
    account's email with a code, their organization or a Dilarion admin
    approves, and a fresh recovery code is emailed to them (never shown to the
    approver). Older apps still submit by phone number with no email check."""
    __tablename__ = "password_reset_requests"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=True)
    # verifying (email code sent, not submitted yet) / pending / approved / denied / superseded
    status = Column(String(20), default="pending")
    requested_at = Column(DateTime, default=func.now())
    processed_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    processed_at = Column(DateTime, nullable=True)
    # Email-verified flow: the person proves they own the account's email with a
    # one-time code, then their organization or a Dilarion admin approves, and a
    # fresh recovery code is emailed to them.
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    email_code_hash = Column(String(64), nullable=True)
    email_code_sent_at = Column(DateTime, nullable=True)
    email_code_expires_at = Column(DateTime, nullable=True)
    email_code_attempts = Column(Integer, nullable=True)
    verified_at = Column(DateTime, nullable=True)
    decision_note = Column(Text, nullable=True)

    user = relationship("User", foreign_keys=[user_id])
    processed_by = relationship("User", foreign_keys=[processed_by_id])


class RetentionPolicy(Base):
    """Single global row (no multi-tenant concept yet, so this is site-wide) —
    superadmin-set. When auto_delete_days is set, a periodic job hard-deletes
    messages (and their attached Media) older than that many days, on top of
    (not instead of) the existing per-message disappearing-message feature."""
    __tablename__ = "retention_policy"

    id = Column(Integer, primary_key=True, index=True)
    auto_delete_days = Column(Integer, nullable=True)  # null = disabled
    updated_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())

    updated_by = relationship("User", foreign_keys=[updated_by_id])


class Webhook(Base):
    """Superadmin-managed outbound webhook — lets a customer connect Dilarion
    events to their own tools. Delivery is fire-and-forget with HMAC-SHA256
    signing (X-Dilarion-Signature) so the receiver can verify authenticity."""
    __tablename__ = "webhooks"

    id = Column(Integer, primary_key=True, index=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    url = Column(String(512), nullable=False)
    secret = Column(String(64), nullable=False)
    event_types = Column(JSON, nullable=False)  # list of subscribed event names, e.g. ["message.sent", "meeting.scheduled"]
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=func.now())
    last_triggered_at = Column(DateTime, nullable=True)
    last_status_code = Column(Integer, nullable=True)
    failure_count = Column(Integer, default=0)

    created_by = relationship("User", foreign_keys=[created_by_id])


class Meeting(Base):
    """
    A meeting scheduled for a future time. Independent of an active call —
    becomes a standalone ConferenceSession (via the same call_id-omitted path
    instant meetings already use) once someone actually joins, so there's no
    parallel calling mechanism to maintain.
    """
    __tablename__ = "meetings"

    id = Column(Integer, primary_key=True, index=True)
    creator_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=True)
    title = Column(String(255), nullable=True)
    scheduled_at = Column(DateTime, nullable=False)
    duration_minutes = Column(Integer, default=60)
    recurrence = Column(String(20), nullable=True)  # null/"daily"/"weekly"/"monthly"
    join_code = Column(String(16), unique=True, nullable=False, index=True)
    status = Column(String(20), default="upcoming")  # upcoming/live/ended/cancelled
    conference_id = Column(Integer, ForeignKey("conference_sessions.id"), nullable=True)
    reminder_sent = Column(Boolean, default=False)
    # Host-set at scheduling time. Only gates /meetings/join_by_code (anyone
    # with the code) — explicit per-user invites already carry the host's
    # consent, so instant meetings (invite-only, no open code) don't need this.
    waiting_room_enabled = Column(Boolean, default=False)
    created_at = Column(DateTime, default=func.now())

    creator = relationship("User", foreign_keys=[creator_id])
    participants = relationship("MeetingParticipant", back_populates="meeting")


class MeetingParticipant(Base):
    """Invitee of a scheduled meeting — mirrors ConferenceParticipant's shape."""
    __tablename__ = "meeting_participants"

    id = Column(Integer, primary_key=True, index=True)
    meeting_id = Column(Integer, ForeignKey("meetings.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    meeting = relationship("Meeting", back_populates="participants")
    user = relationship("User", foreign_keys=[user_id])


class PersonalPlan(Base):
    """A calendar item that isn't a meeting — the user's own plan, visible
    only to them. Shares the same calendar feed as Meeting occurrences on
    the client side, but has no participants, join code, or conference."""
    __tablename__ = "personal_plans"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    title = Column(String(255), nullable=False)
    notes = Column(Text, nullable=True)
    starts_at = Column(DateTime, nullable=False)
    ends_at = Column(DateTime, nullable=True)
    all_day = Column(Boolean, default=False)
    created_at = Column(DateTime, default=func.now())

    user = relationship("User", foreign_keys=[user_id])


class GoogleCalendarLink(Base):
    """OAuth token pair for a user's linked Google account, used to pull
    their Google Calendar events into the same merged calendar feed and to
    push Dilarion meetings/tasks into it. Tokens are the standard Google
    OAuth2 refresh/access pair — access_token is short-lived and refreshed
    via refresh_token as needed."""
    __tablename__ = "google_calendar_links"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, unique=True)
    google_email = Column(String(255), nullable=True)
    access_token = Column(Text, nullable=False)
    refresh_token = Column(Text, nullable=False)
    token_expires_at = Column(DateTime, nullable=True)
    calendar_id = Column(String(255), default="primary")
    # Space-separated scopes Google actually granted at consent time. Links
    # created before push support carry the read-only scope, so the client is
    # told to re-link (needs_relink) rather than silently failing to write.
    granted_scope = Column(Text, nullable=True)
    linked_at = Column(DateTime, default=func.now())
    last_synced_at = Column(DateTime, nullable=True)

    user = relationship("User", foreign_keys=[user_id])


class GoogleCalendarEventLink(Base):
    """Maps one Dilarion meeting/task to the Google Calendar event that
    mirrors it for one user. Exists so a reschedule patches the same event
    and a cancellation deletes it, instead of every sync creating a
    duplicate. One row per (user, source) pair."""
    __tablename__ = "google_calendar_event_links"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    source_type = Column(String(20), nullable=False)  # "meeting" | "task"
    source_id = Column(Integer, nullable=False)
    google_event_id = Column(String(1024), nullable=False)
    calendar_id = Column(String(255), default="primary")
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())

    user = relationship("User", foreign_keys=[user_id])

    __table_args__ = (
        UniqueConstraint("user_id", "source_type", "source_id", name="uq_google_event_link_source"),
    )


class ChatSettings(Base):
    """Per-user, per-thread preferences — archive/mute/lock/delete are all
    purely local to the user who set them (never visible to or affecting the
    other party), same as WhatsApp. Exactly one of peer_username/group_id is
    set, identifying a DM thread or a group thread respectively.

    delete-chat is soft: deleted_before just marks a cutoff timestamp, and
    message-history endpoints filter anything at/before it out for this user
    only — the messages themselves (and the other party's copy) are
    untouched, matching "Delete chat" (not "Delete for everyone")."""
    __tablename__ = "chat_settings"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    peer_username = Column(String(100), nullable=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=True)
    is_archived = Column(Boolean, default=False)
    is_muted = Column(Boolean, default=False)
    muted_until = Column(DateTime, nullable=True)  # null while is_muted=True means muted indefinitely
    is_locked = Column(Boolean, default=False)
    deleted_before = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())

    user = relationship("User", foreign_keys=[user_id])

    __table_args__ = (
        UniqueConstraint("user_id", "peer_username", "group_id", name="uq_chat_settings_target"),
    )


class Task(Base):
    """A unit of work an admin (site-wide or group-scoped) assigns. Can be a
    single assignment (one TaskAssignee row) or, for a breakout task, split
    across several TaskGroup sub-teams who each submit their own report;
    the reports get compiled into one via the existing Ollama summarizer."""
    __tablename__ = "tasks"

    id = Column(Integer, primary_key=True, index=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    due_at = Column(DateTime, nullable=True)
    status = Column(String(20), default="open")  # open/in_progress/completed/cancelled
    # urgent / high / normal / low
    priority = Column(String(10), default="normal", server_default=text("'normal'"), nullable=True)
    is_breakout = Column(Boolean, default=False)
    compiled_report = Column(Text, nullable=True)  # AI-compiled summary across all TaskGroup reports
    compiled_report_at = Column(DateTime, nullable=True)
    # JSON list of {"heading", "body", "sources": [team names]} — which
    # breakout team(s) each part of compiled_report came from. Drives the
    # report "tree" (section ← team ← staff) in the apps and the .docx export.
    compiled_sections = Column(Text, nullable=True)
    created_at = Column(DateTime, default=func.now())
    # null/"daily"/"weekly"/"monthly" — same vocabulary as Meeting.recurrence.
    # On completion, a recurring task spawns its next occurrence (fresh row,
    # same assignees/breakout shape, due_at advanced) rather than pre-
    # materializing every future instance up front.
    recurrence = Column(String(20), nullable=True)
    reminder_sent = Column(Boolean, default=False)

    group = relationship("Group", foreign_keys=[group_id])
    created_by = relationship("User", foreign_keys=[created_by_id])
    assignees = relationship("TaskAssignee", back_populates="task", cascade="all, delete-orphan")
    breakout_groups = relationship("TaskGroup", back_populates="task", cascade="all, delete-orphan")


class TaskAssignee(Base):
    """One assignee of a non-breakout task (or, for a breakout task, a
    member not yet placed into a TaskGroup). Each assignee tracks their own
    completion state independently."""
    __tablename__ = "task_assignees"

    id = Column(Integer, primary_key=True, index=True)
    task_id = Column(Integer, ForeignKey("tasks.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    status = Column(String(20), default="assigned")  # assigned/in_progress/completed
    assigned_at = Column(DateTime, default=func.now())
    completed_at = Column(DateTime, nullable=True)

    task = relationship("Task", back_populates="assignees")
    user = relationship("User", foreign_keys=[user_id])


class TaskGroup(Base):
    """A breakout sub-team for a task — 2+ people working their slice of it
    together, submitting one shared report for the group."""
    __tablename__ = "task_groups"

    id = Column(Integer, primary_key=True, index=True)
    task_id = Column(Integer, ForeignKey("tasks.id"), nullable=False)
    name = Column(String(100), nullable=True)
    report_text = Column(Text, nullable=True)
    report_submitted_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    report_submitted_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=func.now())

    task = relationship("Task", back_populates="breakout_groups")
    members = relationship("TaskGroupMember", back_populates="task_group", cascade="all, delete-orphan")
    report_submitted_by = relationship("User", foreign_keys=[report_submitted_by_id])


class TaskGroupMember(Base):
    __tablename__ = "task_group_members"

    id = Column(Integer, primary_key=True, index=True)
    task_group_id = Column(Integer, ForeignKey("task_groups.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    # Each staff member on a breakout team now submits their OWN report; the
    # team's report is the collection of these, and the AI compiler cites each
    # staffer's contribution. (TaskGroup.report_text stays for legacy tasks
    # that submitted one shared team report before this change.)
    report_text = Column(Text, nullable=True)
    report_submitted_at = Column(DateTime, nullable=True)

    task_group = relationship("TaskGroup", back_populates="members")
    user = relationship("User", foreign_keys=[user_id])
    revisions = relationship("TaskMemberReportRevision", back_populates="member", cascade="all, delete-orphan")


class TaskMemberReportRevision(Base):
    """One saved version of a staff member's breakout report. A new row is
    appended every time they (re)submit, so the apps can show a "branch tree"
    of how the report evolved — who changed what, when."""
    __tablename__ = "task_member_report_revisions"

    id = Column(Integer, primary_key=True, index=True)
    task_group_member_id = Column(Integer, ForeignKey("task_group_members.id"), nullable=False)
    report_text = Column(Text, nullable=False)
    created_at = Column(DateTime, default=func.now())

    member = relationship("TaskGroupMember", back_populates="revisions")


class CommandAuditLog(Base):
    """Audit trail for every admin monitoring command — super admin visibility"""
    __tablename__ = "command_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    command_id = Column(Integer, ForeignKey("remote_commands.id"), nullable=True)
    admin_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    target_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    command_type = Column(String(50), nullable=False)
    action = Column(String(20), nullable=False)   # issued, delivered, executing, done, failed, stopped
    timestamp = Column(DateTime, default=datetime.utcnow)  # naive UTC; serialized as UTC by _iso
    metadata_ = Column("metadata", JSON, nullable=True)

    admin = relationship("User", foreign_keys=[admin_id])
    target_user = relationship("User", foreign_keys=[target_user_id])
    command = relationship("RemoteCommand", foreign_keys=[command_id])


class BlockedApp(Base):
    """Admin-defined list of process names the org's device policy disallows
    on staff desktops — the desktop compliance agent polls this and matches
    it against its own running-process list (see list_running_processes)."""
    __tablename__ = "blocked_apps"

    id = Column(Integer, primary_key=True, index=True)
    process_name = Column(String(120), unique=True, nullable=False, index=True)  # lowercase, e.g. "discord.exe" / "telegram"
    label = Column(String(120), nullable=True)  # human-readable, e.g. "Discord"
    added_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=func.now())

    added_by = relationship("User", foreign_keys=[added_by_admin_id])


class PolicyViolationScreenshot(Base):
    """One row per detected blocked-app-running event, with a screenshot the
    desktop agent captured at the moment of detection as evidence. Only ever
    created for a user whose MonitoringConsent.allow_app_policy_monitoring is
    True — enforced server-side in the upload endpoint, not just trusted from
    the client."""
    __tablename__ = "policy_violation_screenshots"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    process_name = Column(String(120), nullable=False)
    device_hostname = Column(String(255), nullable=True)
    screenshot_path = Column(String(512), nullable=False)
    detected_at = Column(DateTime, default=func.now(), index=True)
    reviewed = Column(Boolean, default=False)
    reviewed_by_admin_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)

    user = relationship("User", foreign_keys=[user_id])
    reviewed_by = relationship("User", foreign_keys=[reviewed_by_admin_id])


class ServiceEvent(Base):
    """One row per traced operation across every backend feature (calls, messages,
    media, meetings, copilot, encryption/decryption, webhooks, auth, ...) — the
    data source for the realtime service-health monitor. `detail` is a short
    error string for tracing, never message plaintext or media content."""
    __tablename__ = "service_events"

    id = Column(Integer, primary_key=True, index=True)
    service = Column(String(40), nullable=False, index=True)
    event_type = Column(String(80), nullable=False)
    status = Column(String(10), nullable=False, default="ok")  # "ok" | "error"
    detail = Column(Text, nullable=True)
    duration_ms = Column(Integer, nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    # Resolved from the acting user when the event is written, so the monitor
    # can be read per tenant without joining users on every event query. Null
    # for events with no user (webhook deliveries, uptime probes, auth failures
    # that never identified anyone).
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    created_at = Column(DateTime, default=func.now(), index=True)

    user = relationship("User", foreign_keys=[user_id])


class UptimeTarget(Base):
    """One endpoint the uptime checker probes on a schedule.

    organization_id is nullable on purpose: null means a platform-wide target
    (the API, the web site, the admin console) that is not owned by any tenant.
    """
    __tablename__ = "uptime_targets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    url = Column(String(1000), nullable=False)
    method = Column(String(8), nullable=False, default="GET")  # "GET" | "HEAD"
    expected_status = Column(Integer, nullable=False, default=200)
    interval_seconds = Column(Integer, nullable=False, default=60)
    timeout_ms = Column(Integer, nullable=False, default=10000)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=func.now(), nullable=False)

    # Denormalized from the latest UptimeCheck so the scheduler's due-target
    # query and the page's status column don't need a per-target subquery.
    last_checked_at = Column(DateTime, nullable=True)
    last_status = Column(String(10), nullable=False, default="unknown")  # "up" | "down" | "unknown"
    last_response_ms = Column(Integer, nullable=True)
    last_error = Column(String(300), nullable=True)

    organization = relationship("Organization", foreign_keys=[organization_id])
    __table_args__ = (
        Index("ix_uptime_targets_active_last_checked", "is_active", "last_checked_at"),
    )


class UptimeCheck(Base):
    """One probe result. The raw series behind the response-time chart and the
    uptime percentage; rows are small and pruned by the retention policy."""
    __tablename__ = "uptime_checks"

    id = Column(Integer, primary_key=True, index=True)
    target_id = Column(Integer, ForeignKey("uptime_targets.id"), nullable=False, index=True)
    checked_at = Column(DateTime, default=func.now(), nullable=False, index=True)
    ok = Column(Boolean, nullable=False)
    status_code = Column(Integer, nullable=True)
    response_ms = Column(Integer, nullable=True)
    # Short reason only ("HTTP 502", "connect timeout") — never a response body.
    error = Column(String(300), nullable=True)

    target = relationship("UptimeTarget", foreign_keys=[target_id])


class UptimeIncident(Base):
    """A down window: opened by the first failed probe, closed by the first
    successful one. Kept as its own row so the page can show incident history
    and durations without scanning the check series."""
    __tablename__ = "uptime_incidents"

    id = Column(Integer, primary_key=True, index=True)
    target_id = Column(Integer, ForeignKey("uptime_targets.id"), nullable=False, index=True)
    started_at = Column(DateTime, default=func.now(), nullable=False, index=True)
    resolved_at = Column(DateTime, nullable=True)
    last_error = Column(String(300), nullable=True)
    checks_failed = Column(Integer, nullable=False, default=0)

    target = relationship("UptimeTarget", foreign_keys=[target_id])


# Latency histogram slots on EndpointMetric, in order, paired with the upper
# bound each represents in milliseconds. The final slot is the overflow:
# everything at or above the last bound. Declared here and imported by the
# backend so the column names and the bounds cannot drift apart.
ENDPOINT_LATENCY_BUCKETS = (
    ("lat_lt_10", 10),
    ("lat_lt_25", 25),
    ("lat_lt_50", 50),
    ("lat_lt_100", 100),
    ("lat_lt_250", 250),
    ("lat_lt_500", 500),
    ("lat_lt_1000", 1000),
    ("lat_lt_2500", 2500),
)
ENDPOINT_LATENCY_OVERFLOW_COLUMN = "lat_ge_2500"


class EndpointMetric(Base):
    """One minute of real traffic for one route.

    Every request the API serves is timed by a middleware and folded into an
    in-process counter, which is flushed here in bulk. A row per request would
    be far too much data for a messaging backend, and probing every route
    synthetically is not an option — most of the 300-odd routes are POST, PUT
    or DELETE with real side effects, and probing them would send messages and
    delete accounts. Measuring the traffic actually served is the only way to
    cover every endpoint without breaking any of them.

    A route with no row in the window has had no traffic, which the page
    reports as such rather than as 100% uptime.
    """
    __tablename__ = "endpoint_metrics"

    id = Column(Integer, primary_key=True, index=True)
    # The route template ("/admin/users/{username}"), never the concrete path:
    # a row per id would make this table enormous and useless. Requests that
    # matched no route collapse to the single literal "<unmatched>".
    route = Column(String(300), nullable=False)
    method = Column(String(8), nullable=False)
    # Truncated to the minute, naive UTC. Naive because the column is a plain
    # timestamp, and an aware value does not round-trip equal to the one that
    # went in — which is what the flush uses to spot an existing minute.
    bucket = Column(DateTime, nullable=False)

    request_count = Column(Integer, nullable=False, default=0)
    # Split so "uptime" can mean server-side health (5xx) without hiding the
    # 4xx sharing the same route: a 409 from the one-device login rule is not
    # the endpoint being down.
    success_count = Column(Integer, nullable=False, default=0)
    client_error_count = Column(Integer, nullable=False, default=0)
    server_error_count = Column(Integer, nullable=False, default=0)

    duration_sum_ms = Column(BigInteger, nullable=False, default=0)
    duration_max_ms = Column(Integer, nullable=False, default=0)

    # One column per entry in ENDPOINT_LATENCY_BUCKETS, plus the overflow. Real
    # columns rather than a JSON blob so Postgres can SUM them across a window
    # — that is what makes a window-wide p95 possible without keeping a row per
    # request, and what lets the upsert merge counts arithmetically.
    lat_lt_10 = Column(Integer, nullable=False, default=0)
    lat_lt_25 = Column(Integer, nullable=False, default=0)
    lat_lt_50 = Column(Integer, nullable=False, default=0)
    lat_lt_100 = Column(Integer, nullable=False, default=0)
    lat_lt_250 = Column(Integer, nullable=False, default=0)
    lat_lt_500 = Column(Integer, nullable=False, default=0)
    lat_lt_1000 = Column(Integer, nullable=False, default=0)
    lat_lt_2500 = Column(Integer, nullable=False, default=0)
    lat_ge_2500 = Column(Integer, nullable=False, default=0)

    __table_args__ = (
        # Makes the flush's ON CONFLICT target exact, and serves per-route reads.
        UniqueConstraint("route", "method", "bucket", name="uq_endpoint_metrics_route_method_bucket"),
        # Serves the window scan behind the overview and the nightly prune,
        # both of which filter on bucket alone.
        Index("ix_endpoint_metrics_bucket_route", "bucket", "route"),
    )


# Database connection configuration
DATABASE_URL = os.getenv(
    "DATABASE_URL", 
    "postgresql://user:password@localhost:5432/secure_messaging"
)

# Create engine and session factory
engine = create_engine(DATABASE_URL, echo=False)  # Set echo=True for SQL debugging
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def create_tables():
    """Create all database tables"""
    Base.metadata.create_all(bind=engine)
    print("✅ Database tables created successfully!")

def get_db():
    """Dependency to get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

if __name__ == "__main__":
    # Create tables when run directly
    create_tables()
