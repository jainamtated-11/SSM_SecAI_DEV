from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.audit import AuditLog
from app.models.compliance import ComplianceRecord
from app.models.framework import Control
from app.models.user import User
from app.routers.auth import get_current_user

router = APIRouter(prefix="/api/compliance", tags=["compliance"])


# ── Pydantic schemas ────────────────────────────────────────────────────

class ComplianceCreate(BaseModel):
    control_id: int
    status: str  # pass, fail, partial, not_assessed
    evidence_type: str = "manual"
    evidence_ref: str | None = None
    notes: str | None = None


class ComplianceUpdate(BaseModel):
    status: str | None = None
    evidence_type: str | None = None
    evidence_ref: str | None = None
    notes: str | None = None


class ComplianceOut(BaseModel):
    id: int
    control_id: int
    control_code: str | None = None
    control_title: str | None = None
    domain: str | None = None
    status: str
    evidence_type: str
    evidence_ref: str | None
    notes: str | None
    assessed_at: str | None
    assessed_by: str | None
    created_at: str | None
    updated_at: str | None

    class Config:
        from_attributes = True


class ComplianceListResponse(BaseModel):
    items: list[ComplianceOut]
    total: int
    limit: int
    offset: int


VALID_STATUSES = {"pass", "fail", "partial", "not_assessed"}


# ── Routes ───────────────────────────────────────────────────────────────

@router.get("", response_model=ComplianceListResponse)
async def list_compliance(
    status_filter: str | None = Query(None, alias="status"),
    domain: str | None = None,
    framework_id: int | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List compliance records with filters and pagination."""
    query = (
        db.query(ComplianceRecord, Control)
        .join(Control, ComplianceRecord.control_id == Control.id)
    )

    if status_filter:
        query = query.filter(ComplianceRecord.status == status_filter)
    if domain:
        query = query.filter(Control.domain == domain)
    if framework_id:
        query = query.filter(Control.framework_id == framework_id)

    total = query.count()
    rows = (
        query.order_by(ComplianceRecord.updated_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    items = []
    for record, control in rows:
        items.append(
            ComplianceOut(
                id=record.id,
                control_id=record.control_id,
                control_code=control.control_id,
                control_title=control.title,
                domain=control.domain,
                status=record.status,
                evidence_type=record.evidence_type,
                evidence_ref=record.evidence_ref,
                notes=record.notes,
                assessed_at=record.assessed_at.isoformat() if record.assessed_at else None,
                assessed_by=record.assessed_by,
                created_at=record.created_at.isoformat() if record.created_at else None,
                updated_at=record.updated_at.isoformat() if record.updated_at else None,
            )
        )

    return ComplianceListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=ComplianceOut, status_code=status.HTTP_201_CREATED)
async def create_compliance(
    payload: ComplianceCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Create a manual compliance record."""
    if payload.status not in VALID_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status. Must be one of: {', '.join(VALID_STATUSES)}",
        )

    control = db.query(Control).filter(Control.id == payload.control_id).first()
    if not control:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Control not found",
        )

    record = ComplianceRecord(
        control_id=payload.control_id,
        status=payload.status,
        evidence_type=payload.evidence_type,
        evidence_ref=payload.evidence_ref,
        notes=payload.notes,
        assessed_at=datetime.now(timezone.utc),
        assessed_by=current_user.username,
    )
    db.add(record)
    db.flush()

    audit = AuditLog(
        action="create",
        entity_type="compliance_record",
        entity_id=record.id,
        new_value={
            "control_id": payload.control_id,
            "status": payload.status,
            "evidence_type": payload.evidence_type,
        },
        user=current_user.username,
        ip_address=request.client.host if request.client else None,
    )
    db.add(audit)
    db.commit()
    db.refresh(record)

    return ComplianceOut(
        id=record.id,
        control_id=record.control_id,
        control_code=control.control_id,
        control_title=control.title,
        domain=control.domain,
        status=record.status,
        evidence_type=record.evidence_type,
        evidence_ref=record.evidence_ref,
        notes=record.notes,
        assessed_at=record.assessed_at.isoformat() if record.assessed_at else None,
        assessed_by=record.assessed_by,
        created_at=record.created_at.isoformat() if record.created_at else None,
        updated_at=record.updated_at.isoformat() if record.updated_at else None,
    )


@router.put("/{record_id}", response_model=ComplianceOut)
async def update_compliance(
    record_id: int,
    payload: ComplianceUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update an existing compliance record."""
    record = db.query(ComplianceRecord).filter(ComplianceRecord.id == record_id).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Compliance record not found",
        )

    old_values = {
        "status": record.status,
        "evidence_type": record.evidence_type,
        "evidence_ref": record.evidence_ref,
        "notes": record.notes,
    }

    if payload.status is not None:
        if payload.status not in VALID_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid status. Must be one of: {', '.join(VALID_STATUSES)}",
            )
        record.status = payload.status
    if payload.evidence_type is not None:
        record.evidence_type = payload.evidence_type
    if payload.evidence_ref is not None:
        record.evidence_ref = payload.evidence_ref
    if payload.notes is not None:
        record.notes = payload.notes

    record.assessed_at = datetime.now(timezone.utc)
    record.assessed_by = current_user.username
    record.updated_at = datetime.now(timezone.utc)

    new_values = {
        "status": record.status,
        "evidence_type": record.evidence_type,
        "evidence_ref": record.evidence_ref,
        "notes": record.notes,
    }

    audit = AuditLog(
        action="update",
        entity_type="compliance_record",
        entity_id=record.id,
        old_value=old_values,
        new_value=new_values,
        user=current_user.username,
        ip_address=request.client.host if request.client else None,
    )
    db.add(audit)
    db.commit()
    db.refresh(record)

    control = db.query(Control).filter(Control.id == record.control_id).first()

    return ComplianceOut(
        id=record.id,
        control_id=record.control_id,
        control_code=control.control_id if control else None,
        control_title=control.title if control else None,
        domain=control.domain if control else None,
        status=record.status,
        evidence_type=record.evidence_type,
        evidence_ref=record.evidence_ref,
        notes=record.notes,
        assessed_at=record.assessed_at.isoformat() if record.assessed_at else None,
        assessed_by=record.assessed_by,
        created_at=record.created_at.isoformat() if record.created_at else None,
        updated_at=record.updated_at.isoformat() if record.updated_at else None,
    )


@router.delete("/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_compliance(
    record_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Soft delete a compliance record (logged in audit, record removed)."""
    record = db.query(ComplianceRecord).filter(ComplianceRecord.id == record_id).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Compliance record not found",
        )

    audit = AuditLog(
        action="delete",
        entity_type="compliance_record",
        entity_id=record.id,
        old_value={
            "control_id": record.control_id,
            "status": record.status,
            "evidence_type": record.evidence_type,
        },
        user=current_user.username,
        ip_address=request.client.host if request.client else None,
    )
    db.add(audit)
    db.delete(record)
    db.commit()
