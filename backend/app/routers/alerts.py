from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.alert import WazuhAlert
from app.models.user import User
from app.routers.auth import get_current_user

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


# ── Pydantic schemas ────────────────────────────────────────────────────

class AlertOut(BaseModel):
    id: int
    wazuh_id: str
    rule_id: str
    rule_description: str | None
    level: int
    agent_id: str | None
    agent_name: str | None
    compliance_tags: dict | None
    timestamp: str | None

    class Config:
        from_attributes = True


class AlertListResponse(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class AlertStats(BaseModel):
    total_alerts: int
    by_level: list[dict]
    by_agent: list[dict]
    by_rule: list[dict]


# ── Routes ───────────────────────────────────────────────────────────────

@router.get("", response_model=AlertListResponse)
async def list_alerts(
    level: int | None = None,
    agent_id: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List cached Wazuh alerts with optional filters."""
    query = db.query(WazuhAlert)

    if level is not None:
        query = query.filter(WazuhAlert.level >= level)
    if agent_id:
        query = query.filter(WazuhAlert.agent_id == agent_id)
    if date_from:
        query = query.filter(WazuhAlert.timestamp >= date_from)
    if date_to:
        query = query.filter(WazuhAlert.timestamp <= date_to)

    total = query.count()
    alerts = (
        query.order_by(WazuhAlert.timestamp.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    items = [
        AlertOut(
            id=a.id,
            wazuh_id=a.wazuh_id,
            rule_id=a.rule_id,
            rule_description=a.rule_description,
            level=a.level,
            agent_id=a.agent_id,
            agent_name=a.agent_name,
            compliance_tags=a.compliance_tags,
            timestamp=a.timestamp.isoformat() if a.timestamp else None,
        )
        for a in alerts
    ]

    return AlertListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/stats", response_model=AlertStats)
async def alert_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return alert statistics grouped by level, agent, and rule."""
    total = db.query(func.count(WazuhAlert.id)).scalar() or 0

    # By level
    by_level_q = (
        db.query(WazuhAlert.level, func.count(WazuhAlert.id))
        .group_by(WazuhAlert.level)
        .order_by(WazuhAlert.level.desc())
        .all()
    )
    by_level = [{"level": lvl, "count": cnt} for lvl, cnt in by_level_q]

    # By agent
    by_agent_q = (
        db.query(WazuhAlert.agent_name, func.count(WazuhAlert.id))
        .group_by(WazuhAlert.agent_name)
        .order_by(func.count(WazuhAlert.id).desc())
        .limit(10)
        .all()
    )
    by_agent = [{"agent": name or "unknown", "count": cnt} for name, cnt in by_agent_q]

    # By rule
    by_rule_q = (
        db.query(WazuhAlert.rule_id, WazuhAlert.rule_description, func.count(WazuhAlert.id))
        .group_by(WazuhAlert.rule_id, WazuhAlert.rule_description)
        .order_by(func.count(WazuhAlert.id).desc())
        .limit(10)
        .all()
    )
    by_rule = [
        {"rule_id": rid, "description": desc, "count": cnt}
        for rid, desc, cnt in by_rule_q
    ]

    return AlertStats(
        total_alerts=total,
        by_level=by_level,
        by_agent=by_agent,
        by_rule=by_rule,
    )
