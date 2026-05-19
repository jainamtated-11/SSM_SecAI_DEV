from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.compliance import ComplianceRecord
from app.models.framework import Control, Framework
from app.models.user import User
from app.routers.auth import get_current_user
from app.services.score_calculator import get_domain_scores, get_framework_scores

router = APIRouter(prefix="/api/frameworks", tags=["frameworks"])


# ── Pydantic schemas ────────────────────────────────────────────────────

class ControlOut(BaseModel):
    id: int
    control_id: str
    domain: str
    title: str
    description: str | None
    severity: str
    automated: bool
    wazuh_rule_groups: list | None
    applicability: list | None
    status: str | None = None

    class Config:
        from_attributes = True


class FrameworkListItem(BaseModel):
    id: int
    name: str
    version: str
    description: str | None
    score: float
    total_controls: int
    passing: int
    failing: int

    class Config:
        from_attributes = True


class FrameworkDetail(BaseModel):
    id: int
    name: str
    version: str
    description: str | None
    controls: list[ControlOut]
    domain_scores: list[dict]

    class Config:
        from_attributes = True


# ── Routes ───────────────────────────────────────────────────────────────

@router.get("", response_model=list[FrameworkListItem])
async def list_frameworks(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List all frameworks with their compliance scores."""
    scores = get_framework_scores(db)
    results = []
    for s in scores:
        results.append(
            FrameworkListItem(
                id=s["framework_id"],
                name=s["framework_name"],
                version=s["version"],
                description=None,
                score=s["score"],
                total_controls=s["total_controls"],
                passing=s["passing"],
                failing=s["failing"],
            )
        )
    return results


@router.get("/{framework_id}", response_model=FrameworkDetail)
async def get_framework(
    framework_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get framework detail with all controls and their current status."""
    framework = db.query(Framework).filter(Framework.id == framework_id).first()
    if not framework:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Framework not found",
        )

    controls_out = []
    for c in framework.controls:
        latest = (
            db.query(ComplianceRecord)
            .filter(ComplianceRecord.control_id == c.id)
            .order_by(ComplianceRecord.created_at.desc())
            .first()
        )
        controls_out.append(
            ControlOut(
                id=c.id,
                control_id=c.control_id,
                domain=c.domain,
                title=c.title,
                description=c.description,
                severity=c.severity,
                automated=c.automated,
                wazuh_rule_groups=c.wazuh_rule_groups,
                applicability=c.applicability,
                status=latest.status if latest else "not_assessed",
            )
        )

    domain_scores = get_domain_scores(db, framework_id=framework.id)

    return FrameworkDetail(
        id=framework.id,
        name=framework.name,
        version=framework.version,
        description=framework.description,
        controls=controls_out,
        domain_scores=domain_scores,
    )
