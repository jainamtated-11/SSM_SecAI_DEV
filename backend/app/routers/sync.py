from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.routers.auth import get_current_user
from app.services.wazuh_sync import get_sync_status, rebuild_compliance_from_cached, sync_wazuh_alerts

router = APIRouter(prefix="/api/sync", tags=["sync"])


class SyncStatusResponse(BaseModel):
    last_sync: str | None
    alerts_synced: int
    errors: list[str]
    in_progress: bool


class SyncTriggerResponse(BaseModel):
    alerts_synced: int
    errors: list[str]


@router.post("/trigger", response_model=SyncTriggerResponse)
async def trigger_sync(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Manually trigger a Wazuh alert sync."""
    result = await sync_wazuh_alerts(db, user=current_user.username)
    return SyncTriggerResponse(
        alerts_synced=result.get("alerts_synced", 0),
        errors=result.get("errors", []),
    )


class RebuildResponse(BaseModel):
    records_created: int
    alerts_processed: int
    controls_assessed: int


@router.post("/rebuild")
async def rebuild_compliance(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> RebuildResponse:
    """Rebuild all compliance records from cached alerts using current mapping rules."""
    result = rebuild_compliance_from_cached(db)
    return RebuildResponse(**result)


@router.get("/status", response_model=SyncStatusResponse)
async def sync_status(
    current_user: User = Depends(get_current_user),
):
    """Get the status of the last Wazuh sync."""
    status = get_sync_status()
    return SyncStatusResponse(**status)
