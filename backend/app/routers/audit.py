from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.audit import AuditLog
from app.models.user import User
from app.routers.auth import get_current_user

router = APIRouter(prefix="/api/audit-log", tags=["audit"])


# ── Pydantic schemas ────────────────────────────────────────────────────

class AuditOut(BaseModel):
    id: int
    action: str
    entity_type: str
    entity_id: int | None
    old_value: dict | None
    new_value: dict | None
    user: str
    ip_address: str | None
    timestamp: str | None

    class Config:
        from_attributes = True


class AuditListResponse(BaseModel):
    items: list[AuditOut]
    total: int
    limit: int
    offset: int


# ── Routes ───────────────────────────────────────────────────────────────

@router.get("", response_model=AuditListResponse)
async def list_audit_log(
    action: str | None = None,
    entity_type: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List audit log entries with optional filters and pagination."""
    query = db.query(AuditLog)

    if action:
        query = query.filter(AuditLog.action == action)
    if entity_type:
        query = query.filter(AuditLog.entity_type == entity_type)
    if date_from:
        query = query.filter(AuditLog.timestamp >= date_from)
    if date_to:
        query = query.filter(AuditLog.timestamp <= date_to)

    total = query.count()
    entries = (
        query.order_by(AuditLog.timestamp.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    items = [
        AuditOut(
            id=e.id,
            action=e.action,
            entity_type=e.entity_type,
            entity_id=e.entity_id,
            old_value=e.old_value,
            new_value=e.new_value,
            user=e.user,
            ip_address=e.ip_address,
            timestamp=e.timestamp.isoformat() if e.timestamp else None,
        )
        for e in entries
    ]

    return AuditListResponse(items=items, total=total, limit=limit, offset=offset)
