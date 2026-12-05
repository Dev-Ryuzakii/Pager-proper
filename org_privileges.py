"""Organization-wide privileges. One copy so channel and meeting checks cannot drift."""

ORG_PRIVILEGES = {
    "broadcast", "assign_tasks", "call_control", "manage_staff", "manage_groups", "approve_deletions",
    "approve_downloads",
}

# Privileges a staff member only holds when granted by name. The "*" wildcard
# does not include them: approving Drive downloads releases company files, so
# the organization account has to pick each approver deliberately.
EXPLICIT_ONLY_PRIVILEGES = {"approve_downloads"}


def _guest_context(user) -> bool:
    """Acting in another organization as a guest (org_guests.apply_org_context).
    Home privileges never carry over into the host organization."""
    ctx = getattr(user, "_org_ctx", None)
    return bool(ctx is not None and getattr(ctx, "is_guest", False))


def is_org_account(user) -> bool:
    """The organization account itself. A portal-only viewer is not this account."""
    return getattr(user, "user_type", None) == "organization" and not _guest_context(user)


def org_privilege_set(user) -> set:
    """Site admins and the organization account hold every privilege."""
    if _guest_context(user):
        return set()
    if getattr(user, "is_admin", False) or is_org_account(user):
        return set(ORG_PRIVILEGES)
    raw = getattr(user, "org_privileges", None) or []
    granted = {p for p in raw if p in ORG_PRIVILEGES}
    if "*" in raw:
        granted |= ORG_PRIVILEGES - EXPLICIT_ONLY_PRIVILEGES
    return granted


def has_org_privilege(user, name: str) -> bool:
    return name in org_privilege_set(user)


def has_explicit_org_privilege(user, name: str) -> bool:
    """Granted to this staff member by name (no wildcard, no site-admin bypass)."""
    if _guest_context(user):
        return False
    return name in (getattr(user, "org_privileges", None) or [])
