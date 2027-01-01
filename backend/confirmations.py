"""Single-use, action-bound confirmation tokens for AWS remediation actions."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple

from sqlalchemy import select, update

CONFIRMATION_TTL_SECONDS = 300

DESTRUCTIVE_ACTIONS = frozenset(
    {
        "delete_instance",
        "delete_volume",
        "delete_vpc",
        "delete_rds",
        "delete_nat_gateway",
        "release_eip",
    }
)

_SNAPSHOT_INFO: Dict[str, Tuple[bool, str]] = {
    "delete_instance": (
        True,
        "Create an AMI or EBS snapshot before terminating the instance if you need rollback.",
    ),
    "delete_volume": (
        True,
        "Create an EBS snapshot before deleting the volume to enable restoration.",
    ),
    "delete_rds": (
        True,
        "Create a final RDS DB snapshot before deletion to preserve recoverability.",
    ),
    "delete_vpc": (
        False,
        "NO snapshot rollback is available for delete_vpc. Deleted VPC networking cannot be restored from a snapshot.",
    ),
    "delete_nat_gateway": (
        False,
        "NO snapshot rollback is available for delete_nat_gateway. Recreating it allocates a new gateway and requires route updates.",
    ),
    "release_eip": (
        False,
        "NO snapshot rollback is available for release_eip. Once released, the IPv4 address may be assigned to another AWS account.",
    ),
}


class ConfirmationError(ValueError):
    """Raised when a confirmation token is missing, invalid, expired, or reused."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _get_model(model=None):
    if model is not None:
        return model
    from db import ActionConfirmation

    return ActionConfirmation


def is_destructive(action_type: str) -> bool:
    """Return True if ``action_type`` permanently deletes or releases AWS resources."""
    return (action_type or "").strip().lower() in DESTRUCTIVE_ACTIONS


def snapshot_info(action_type: str) -> Tuple[bool, str]:
    """Return ``(snapshot_available, rollback_note)`` for ``action_type``."""
    normalized = (action_type or "").strip().lower()
    if normalized in _SNAPSHOT_INFO:
        return _SNAPSHOT_INFO[normalized]
    return (False, "Non-destructive action; no snapshot rollback required.")


def hash_confirmation_token(token: str) -> str:
    """Return the SHA-256 hex digest of a plaintext confirmation token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_confirmation(
    db,
    user_id: str,
    resource_id: str,
    region: str,
    action_type: str,
    target_type: Optional[str] = None,
    connection_id: Optional[int] = None,
    scan_id: Optional[str] = None,
    ttl_seconds: int = CONFIRMATION_TTL_SECONDS,
    *,
    model=None,
) -> dict:
    """Issue a 5-minute CSPRNG confirmation token stored SHA-256 hashed in DB."""
    if not user_id or not resource_id or not region or not action_type:
        raise ConfirmationError("user_id, resource_id, region, and action_type are required.")

    Model = _get_model(model)
    token = secrets.token_urlsafe(32)
    token_hash = hash_confirmation_token(token)
    now = _utcnow()
    expires_at = now + timedelta(seconds=max(1, int(ttl_seconds)))
    destructive = is_destructive(action_type)
    snap_available, rollback_note = snapshot_info(action_type)

    row = Model(
        token_hash=token_hash,
        user_id=user_id,
        connection_id=connection_id,
        scan_id=scan_id,
        resource_id=resource_id,
        region=region,
        action_type=action_type,
        target_type=target_type,
        is_destructive=destructive,
        rollback_note=rollback_note,
        expires_at=expires_at,
        consumed_at=None,
        created_at=now,
    )
    db.add(row)
    db.commit()

    return {
        "confirmation_token": token,
        "expires_at": expires_at.isoformat() + "Z",
        "is_destructive": destructive,
        "snapshot_available": snap_available,
        "rollback_note": rollback_note,
        "resource_id": resource_id,
        "region": region,
        "action_type": action_type,
        "target_type": target_type,
        "connection_id": connection_id,
        "scan_id": scan_id,
    }


def consume_confirmation(
    db,
    token: str,
    user_id: str,
    resource_id: str,
    region: str,
    action_type: str,
    target_type: Optional[str] = None,
    connection_id: Optional[int] = None,
    *,
    model=None,
) -> dict:
    """Atomically verify and consume a single-use confirmation token."""
    if not token or not isinstance(token, str):
        raise ConfirmationError("Confirmation token is required.")

    Model = _get_model(model)
    token_hash = hash_confirmation_token(token.strip())
    now = _utcnow()

    target_filter = (
        Model.target_type == target_type
        if target_type is not None
        else Model.target_type.is_(None)
    )
    connection_filter = (
        Model.connection_id == connection_id
        if connection_id is not None
        else Model.connection_id.is_(None)
    )

    stmt = (
        update(Model)
        .where(
            Model.token_hash == token_hash,
            Model.user_id == user_id,
            Model.resource_id == resource_id,
            Model.region == region,
            Model.action_type == action_type,
            target_filter,
            connection_filter,
            Model.consumed_at.is_(None),
            Model.expires_at > now,
        )
        .values(consumed_at=now)
    )
    result = db.execute(stmt)
    if result.rowcount != 1:
        db.rollback()
        raise ConfirmationError(
            "Confirmation token is invalid, expired, already used, or does not match this action."
        )

    db.commit()
    row = db.scalars(select(Model).where(Model.token_hash == token_hash)).first()
    return {
        "user_id": row.user_id,
        "connection_id": row.connection_id,
        "scan_id": row.scan_id,
        "resource_id": row.resource_id,
        "region": row.region,
        "action_type": row.action_type,
        "target_type": row.target_type,
        "is_destructive": row.is_destructive,
        "rollback_note": row.rollback_note,
        "consumed_at": row.consumed_at.isoformat() + "Z" if row.consumed_at else None,
    }
