from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.alert import WazuhAlert
from app.models.compliance import ComplianceRecord
from app.models.framework import Control
from app.models.user import User
from app.routers.auth import get_current_user
from app.services.score_calculator import (
    get_domain_scores,
    get_framework_scores,
    get_overall_score,
)

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


class DashboardResponse(BaseModel):
    overall_score: float
    framework_scores: list[dict]
    domain_scores: list[dict]
    recent_alerts: list[dict]
    top_violations: list[dict]
    total_controls: int
    assessed_controls: int

    class Config:
        from_attributes = True


@router.get("", response_model=DashboardResponse)
async def get_dashboard(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return aggregated dashboard data."""
    overall_score = get_overall_score(db)
    framework_scores = get_framework_scores(db)
    domain_scores = get_domain_scores(db)

    # Recent alerts
    recent_alerts_q = (
        db.query(WazuhAlert)
        .order_by(WazuhAlert.timestamp.desc())
        .limit(10)
        .all()
    )
    recent_alerts = [
        {
            "id": a.id,
            "wazuh_id": a.wazuh_id,
            "rule_id": a.rule_id,
            "rule_description": a.rule_description,
            "level": a.level,
            "agent_name": a.agent_name,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
        }
        for a in recent_alerts_q
    ]

    # Top violations: controls with latest status = "fail"
    failing_controls = (
        db.query(Control, ComplianceRecord)
        .join(ComplianceRecord, ComplianceRecord.control_id == Control.id)
        .filter(ComplianceRecord.status == "fail")
        .order_by(ComplianceRecord.updated_at.desc())
        .limit(5)
        .all()
    )
    top_violations = [
        {
            "control_id": c.control_id,
            "title": c.title,
            "domain": c.domain,
            "severity": c.severity,
            "last_assessed": r.assessed_at.isoformat() if r.assessed_at else None,
        }
        for c, r in failing_controls
    ]

    # Counts
    total_controls = db.query(func.count(Control.id)).scalar() or 0
    assessed_controls = (
        db.query(func.count(func.distinct(ComplianceRecord.control_id)))
        .filter(ComplianceRecord.status != "not_assessed")
        .scalar()
        or 0
    )

    return DashboardResponse(
        overall_score=overall_score,
        framework_scores=framework_scores,
        domain_scores=domain_scores,
        recent_alerts=recent_alerts,
        top_violations=top_violations,
        total_controls=total_controls,
        assessed_controls=assessed_controls,
    )
