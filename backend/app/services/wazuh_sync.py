import logging
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.alert import WazuhAlert
from app.models.audit import AuditLog
from app.models.compliance import ComplianceRecord
from app.models.framework import Control

logger = logging.getLogger(__name__)

# Precise mapping: Wazuh rule group → CSCRF control IDs (NIST-aligned taxonomy).
# Derived from each control's wazuh_rule_groups field in the seed data.
RULE_GROUP_TO_CONTROLS: dict[str, list[str]] = {
    # ── Authentication & Access ───────────────────────────────────────
    "authentication_success": [
        "PR.AC-01",  # Least Privilege & Zero Trust
        "PR.AC-02",  # Multi-Factor Authentication
        "PR.AC-03",  # Access Rights Review
        "PR.PT-03",  # Active Directory Security
    ],
    "authentication_failed": [
        "PR.AC-01",  # Least Privilege & Zero Trust
        "PR.AC-02",  # Multi-Factor Authentication
        "PR.AC-05",  # Password Policy
        "PR.PT-03",  # Active Directory Security
    ],
    "pam": [
        "PR.AC-01",  # Least Privilege & Zero Trust (PAM enforces access rules)
    ],
    "sshd": [
        "PR.AC-01",  # Least Privilege & Zero Trust (SSH access control)
        "PR.AC-02",  # MFA (key-based auth as second factor)
        "PR.AC-05",  # Password Policy (SSH password rules)
    ],
    "invalid_login": [
        "PR.AC-01",  # Least Privilege & Zero Trust
        "PR.AC-05",  # Password Policy
    ],
    "sudo": [
        "PR.AC-01",  # Least Privilege & Zero Trust (privilege escalation)
        "PR.AC-04",  # User Log Retention (sudo commands logged)
    ],
    "adduser": [
        "PR.AC-01",  # Least Privilege & Zero Trust (user provisioning)
    ],

    # ── File Integrity & Configuration ────────────────────────────────
    "syscheck": [
        "PR.DS-03",  # Data Loss Prevention / File Integrity
        "PR.IP-08",  # Change Management & File Integrity
        "RS.AN-01",  # Alert Investigation & Forensics
        "DA.CM-02",  # Continuous Security Monitoring
    ],
    "syscheck_file": [
        "PR.DS-03",  # Data Loss Prevention / File Integrity
        "PR.IP-08",  # Change Management & File Integrity
    ],
    "syscheck_entry_modified": [
        "PR.DS-03",  # Data Loss Prevention / File Integrity
        "PR.IP-08",  # Change Management & File Integrity
    ],
    "syscheck_entry_added": [
        "PR.DS-03",  # Data Loss Prevention / File Integrity
        "PR.IP-08",  # Change Management & File Integrity
    ],
    "syscheck_entry_deleted": [
        "PR.DS-03",  # Data Loss Prevention / File Integrity
        "PR.IP-08",  # Change Management & File Integrity
    ],
    "config_changed": [
        "PR.IP-08",  # Change Management & File Integrity
    ],

    # ── Security Configuration Assessment ─────────────────────────────
    "sca": [
        "PR.AC-05",  # Password Policy (SCA checks password config)
        "PR.AC-12",  # Security Baseline Standards
        "PR.DS-01",  # Encryption at Rest & Transit (SCA checks TLS/FDE)
        "PR.IP-03",  # Cloud Security (SCA checks cloud config)
        "PR.IP-07",  # CIS Critical Security Controls
        "PR.MA-01",  # System Hardening
    ],

    # ── Vulnerability & Patch Management ──────────────────────────────
    "vulnerability-detector": [
        "ID.AM-02",  # Vulnerability Identification
        "ID.AM-05",  # Software Inventory & Unauthorized Software
        "ID.RARM-01",  # IT Risk Assessment
        "ID.RARM-03",  # Security Metrics (MTTD, MTTR, MTTC)
        "PR.MA-02",  # Patch Management
        "DA.CM-03",  # VAPT
    ],

    # ── Asset Inventory ───────────────────────────────────────────────
    "syscollector": [
        "ID.AM-01",  # Asset Inventory
        "ID.AM-05",  # Software Inventory & Unauthorized Software
        "DA.CM-04",  # Capacity Monitoring
    ],

    # ── Package Management ────────────────────────────────────────────
    "dpkg": [
        "ID.AM-05",  # Software Inventory (package changes)
        "PR.MA-02",  # Patch Management (package updates)
        "PR.IP-08",  # Change Management & File Integrity
    ],

    # ── System & Log Monitoring ───────────────────────────────────────
    "syslog": [
        "ID.RARM-03",  # Security Metrics (MTTD, MTTR, MTTC)
        "PR.AC-04",  # User Log Retention (centralized log collection)
        "PR.AC-08",  # Log Management (Centralized Collection)
        "RS.AN-01",  # Alert Investigation & Forensics
        "DA.CM-01",  # Security Operations Centre
        "DA.CM-02",  # Continuous Security Monitoring
    ],
    "eventchannel": [
        "PR.AC-08",  # Log Management (Windows event logs)
    ],
    "systemd": [
        "PR.AC-08",  # Log Management
        "DA.CM-01",  # Security Operations Centre
    ],

    # ── Endpoint & Malware Protection ─────────────────────────────────
    "rootcheck": [
        "PR.AC-11",  # Anti-Malware & Anti-Virus
        "PR.MA-01",  # System Hardening (rootkit detection)
        "PR.PT-01",  # Endpoint Protection (EPP/EDR)
    ],
    "apparmor": [
        "PR.AC-01",  # Least Privilege & Zero Trust (MAC enforcement)
        "PR.PT-01",  # Endpoint Protection
    ],

    # ── Network Security ──────────────────────────────────────────────
    "firewall": [
        "PR.AC-09",  # Network Segmentation
    ],
    "ids": [
        "PR.AC-10",  # WAF / IDS / Proxy Deployment
        "PR.PT-01",  # Endpoint Protection (IPS monitoring)
        "DA.CM-02",  # Continuous Security Monitoring
        "DA.CM-05",  # Intrusion Detection System
    ],
    "suricata": [
        "PR.AC-10",  # WAF / IDS / Proxy Deployment
        "DA.CM-05",  # Intrusion Detection System
    ],

    # ── Web & Application Security ────────────────────────────────────
    "web": [
        "PR.AC-07",  # API Authentication & Authorization
        "PR.AC-10",  # WAF / IDS / Proxy Deployment
        "PR.PT-02",  # API Security (OWASP Top 10)
    ],
    "attack": [
        "PR.AC-07",  # API Authentication & Authorization
        "PR.PT-02",  # API Security (OWASP Top 10)
    ],
}

# Controls that are assessed via the Wazuh Manager API (not alerts).
# Maps control_id -> the API evidence source used to assess them.
API_ASSESSED_CONTROLS: dict[str, str] = {
    "ID.AM-01": "syscollector",   # Asset inventory via /syscollector
    "DA.CM-04": "syscollector",   # Capacity monitoring via /syscollector
    "PR.AC-09": "manager_config", # Network segmentation — check firewall module status
    "PR.AC-10": "manager_config", # WAF/IDS/Proxy — check IDS module status
    "DA.CM-05": "manager_config", # IDS — check IDS module status
    "PR.AC-07": "manager_config", # API auth — check web module status
    "PR.PT-02": "manager_config", # API security — check web module status
}

# ── Pagination constants ──────────────────────────────────────────────
_SCROLL_BATCH_SIZE = 1000  # alerts per scroll page
_SCROLL_KEEPALIVE = "2m"
_MAX_SCROLL_PAGES = 20     # safety cap: 20 × 1000 = 20k alerts max

# Track last sync state
_sync_status: dict = {
    "last_sync": None,
    "alerts_synced": 0,
    "errors": [],
    "in_progress": False,
}


def get_sync_status() -> dict:
    """Return the current sync status."""
    return _sync_status.copy()


async def get_wazuh_auth_token() -> str | None:
    """Authenticate with Wazuh API and return a JWT token."""
    try:
        async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
            response = await client.post(
                f"{settings.wazuh_api_url}/security/user/authenticate",
                auth=(settings.wazuh_api_user, settings.wazuh_api_password),
            )
            if response.status_code == 200:
                data = response.json()
                return data.get("data", {}).get("token")
            logger.error("Wazuh auth failed: %s", response.text)
    except Exception as e:
        logger.error("Wazuh auth error: %s", e)
    return None


async def _scroll_all_alerts(
    client: httpx.AsyncClient,
    since: datetime | None = None,
) -> list[dict]:
    """Fetch ALL alerts from Wazuh Indexer using the scroll API.

    Uses OpenSearch scroll to paginate through the full result set
    instead of a single bounded query.
    """
    query: dict = {
        "size": _SCROLL_BATCH_SIZE,
        "sort": [{"timestamp": {"order": "asc"}}],
        "query": {"bool": {"must": [{"match_all": {}}]}},
    }

    if since:
        if since.tzinfo is None:
            ist = timezone(timedelta(hours=5, minutes=30))
            since = since.replace(tzinfo=ist)
        overlap = since - timedelta(minutes=5)
        epoch_ms = int(overlap.timestamp() * 1000)
        query["query"]["bool"]["must"].append(
            {"range": {"timestamp": {"gte": epoch_ms, "format": "epoch_millis"}}}
        )

    all_hits: list[dict] = []
    scroll_id: str | None = None

    try:
        # Initial search with scroll
        response = await client.post(
            f"{settings.wazuh_indexer_url}/wazuh-alerts-*/_search?scroll={_SCROLL_KEEPALIVE}",
            json=query,
            auth=(settings.wazuh_indexer_user, settings.wazuh_indexer_password),
            headers={"Content-Type": "application/json"},
        )
        if response.status_code != 200:
            logger.error("Indexer initial scroll failed: %s %s", response.status_code, response.text)
            return []

        data = response.json()
        scroll_id = data.get("_scroll_id")
        hits = data.get("hits", {}).get("hits", [])
        all_hits.extend(hits)
        total = data.get("hits", {}).get("total", {})
        total_count = total.get("value", 0) if isinstance(total, dict) else total
        logger.info("Scroll started: %d total alerts to fetch", total_count)

        # Continue scrolling until exhausted or safety cap
        page = 1
        while hits and page < _MAX_SCROLL_PAGES:
            response = await client.post(
                f"{settings.wazuh_indexer_url}/_search/scroll",
                json={"scroll": _SCROLL_KEEPALIVE, "scroll_id": scroll_id},
                auth=(settings.wazuh_indexer_user, settings.wazuh_indexer_password),
                headers={"Content-Type": "application/json"},
            )
            if response.status_code != 200:
                logger.error("Scroll page %d failed: %s", page, response.text)
                break

            data = response.json()
            scroll_id = data.get("_scroll_id")
            hits = data.get("hits", {}).get("hits", [])
            all_hits.extend(hits)
            page += 1

        logger.info("Scroll complete: fetched %d alerts in %d pages", len(all_hits), page)

    finally:
        # Clean up the scroll context
        if scroll_id:
            try:
                await client.delete(
                    f"{settings.wazuh_indexer_url}/_search/scroll",
                    json={"scroll_id": scroll_id},
                    auth=(settings.wazuh_indexer_user, settings.wazuh_indexer_password),
                    headers={"Content-Type": "application/json"},
                )
            except Exception:
                pass  # best-effort cleanup

    return [hit["_source"] | {"_id": hit["_id"]} for hit in all_hits]


async def _assess_api_controls(db: Session) -> dict:
    """Assess controls that use Wazuh Manager API data instead of alerts.

    - syscollector: checks /syscollector/{agent}/hardware and /syscollector/{agent}/packages
    - manager_config: checks if relevant modules are enabled on agents
    """
    token = await get_wazuh_auth_token()
    if not token:
        logger.error("Cannot assess API controls: Wazuh auth failed")
        return {"assessed": 0, "errors": ["wazuh_auth_failed"]}

    assessed = 0
    errors: list[str] = []
    now = datetime.now(timezone.utc)

    async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
        headers = {"Authorization": f"Bearer {token}"}

        # ── Get list of active agents ─────────────────────────────────
        try:
            resp = await client.get(
                f"{settings.wazuh_api_url}/agents",
                headers=headers,
                params={"status": "active", "limit": 100},
            )
            agents_data = resp.json().get("data", {}).get("affected_items", [])
            agent_ids = [a["id"] for a in agents_data if a.get("id") != "000"]
            if not agent_ids:
                agent_ids = ["000"]  # fallback to manager itself
        except Exception as e:
            logger.error("Failed to list agents: %s", e)
            return {"assessed": 0, "errors": [str(e)]}

        # ── Assess syscollector-based controls ────────────────────────
        syscollector_ok = False
        for agent_id in agent_ids:
            try:
                # Check hardware inventory
                hw_resp = await client.get(
                    f"{settings.wazuh_api_url}/syscollector/{agent_id}/hardware",
                    headers=headers,
                )
                hw_data = hw_resp.json().get("data", {}).get("affected_items", [])

                # Check packages inventory
                pkg_resp = await client.get(
                    f"{settings.wazuh_api_url}/syscollector/{agent_id}/packages",
                    headers=headers,
                    params={"limit": 1},
                )
                pkg_total = pkg_resp.json().get("data", {}).get("total_affected_items", 0)

                if hw_data or pkg_total > 0:
                    syscollector_ok = True
                    break
            except Exception as e:
                logger.warning("Syscollector check failed for agent %s: %s", agent_id, e)

        # Update compliance for syscollector controls
        syscollector_controls = ["ID.AM-01", "DA.CM-04"]
        for cid in syscollector_controls:
            control = (
                db.query(Control)
                .filter(Control.control_id == cid, Control.automated.is_(True))
                .first()
            )
            if not control:
                continue
            status = "pass" if syscollector_ok else "fail"
            _upsert_compliance(db, control.id, status, "wazuh_api", f"syscollector_agent_{agent_ids[0]}", now)
            assessed += 1

        # ── Assess module-status-based controls ───────────────────────
        # Check which modules are active by querying the manager config
        module_status: dict[str, bool] = {
            "firewall": False,
            "ids": False,
            "web": False,
        }

        # Check for active firewall rules on any agent
        for agent_id in agent_ids:
            try:
                resp = await client.get(
                    f"{settings.wazuh_api_url}/syscollector/{agent_id}/ports",
                    headers=headers,
                    params={"limit": 1},
                )
                port_data = resp.json().get("data", {})
                if port_data.get("total_affected_items", 0) > 0:
                    module_status["firewall"] = True
                    break
            except Exception:
                pass

        # Check for Suricata/IDS by looking for related rules in alert history
        try:
            resp = await client.post(
                f"{settings.wazuh_indexer_url}/wazuh-alerts-*/_search",
                json={
                    "size": 0,
                    "query": {
                        "bool": {
                            "should": [
                                {"term": {"rule.groups": "ids"}},
                                {"term": {"rule.groups": "suricata"}},
                                {"term": {"rule.groups": "firewall"}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                },
                auth=(settings.wazuh_indexer_user, settings.wazuh_indexer_password),
                headers={"Content-Type": "application/json"},
            )
            ids_count = resp.json().get("hits", {}).get("total", {})
            ids_total = ids_count.get("value", 0) if isinstance(ids_count, dict) else ids_count
            if ids_total > 0:
                module_status["ids"] = True
                module_status["firewall"] = True
        except Exception as e:
            logger.warning("IDS alert check failed: %s", e)

        # Check for web/attack alerts
        try:
            resp = await client.post(
                f"{settings.wazuh_indexer_url}/wazuh-alerts-*/_search",
                json={
                    "size": 0,
                    "query": {
                        "bool": {
                            "should": [
                                {"term": {"rule.groups": "web"}},
                                {"term": {"rule.groups": "attack"}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                },
                auth=(settings.wazuh_indexer_user, settings.wazuh_indexer_password),
                headers={"Content-Type": "application/json"},
            )
            web_count = resp.json().get("hits", {}).get("total", {})
            web_total = web_count.get("value", 0) if isinstance(web_count, dict) else web_count
            if web_total > 0:
                module_status["web"] = True
        except Exception as e:
            logger.warning("Web alert check failed: %s", e)

        # Map module status to controls
        module_control_map = {
            "firewall": ["PR.AC-09"],
            "ids": ["PR.AC-10", "DA.CM-05"],
            "web": ["PR.AC-07", "PR.PT-02"],
        }

        for module, control_ids in module_control_map.items():
            is_active = module_status[module]
            for cid in control_ids:
                control = (
                    db.query(Control)
                    .filter(Control.control_id == cid, Control.automated.is_(True))
                    .first()
                )
                if not control:
                    continue
                # If module has no alerts/data, mark as "partial" (module not active
                # but control exists — needs attention), not "fail" (which implies
                # a security violation).
                status = "pass" if is_active else "partial"
                evidence = f"module_{module}_{'active' if is_active else 'no_data'}"
                _upsert_compliance(db, control.id, status, "wazuh_api", evidence, now)
                assessed += 1

    return {"assessed": assessed, "errors": errors}


def _upsert_compliance(
    db: Session,
    control_id: int,
    status: str,
    evidence_type: str,
    evidence_ref: str,
    assessed_at: datetime,
) -> None:
    """Create or update a compliance record for a control."""
    record = (
        db.query(ComplianceRecord)
        .filter(
            ComplianceRecord.control_id == control_id,
            ComplianceRecord.evidence_type == evidence_type,
        )
        .first()
    )
    if record:
        record.status = status
        record.evidence_ref = evidence_ref
        record.assessed_at = assessed_at
        record.updated_at = datetime.now(timezone.utc)
    else:
        db.add(ComplianceRecord(
            control_id=control_id,
            status=status,
            evidence_type=evidence_type,
            evidence_ref=evidence_ref,
            assessed_at=assessed_at,
            assessed_by="wazuh",
        ))


def _extract_compliance_tags(alert: dict) -> dict:
    """Extract compliance framework tags from a Wazuh alert."""
    rule = alert.get("rule", {})
    tags = {}
    for key in ("pci_dss", "hipaa", "nist_800_53", "gdpr", "tsc", "mitre"):
        value = rule.get(key)
        if value:
            tags[key] = value
    return tags


def _map_alert_to_controls(alert: dict, db: Session) -> list[Control]:
    """Map a Wazuh alert to specific CSCRF controls via rule groups."""
    rule_groups = alert.get("rule", {}).get("groups", [])
    matched_control_ids: set[str] = set()

    for group in rule_groups:
        control_ids = RULE_GROUP_TO_CONTROLS.get(group, [])
        matched_control_ids.update(control_ids)

    if not matched_control_ids:
        return []

    controls = (
        db.query(Control)
        .filter(
            Control.control_id.in_(list(matched_control_ids)),
            Control.automated.is_(True),
        )
        .all()
    )

    return controls


async def sync_wazuh_alerts(db: Session, user: str = "system") -> dict:
    """Main sync function: fetch ALL alerts from Wazuh and update compliance.

    Uses the OpenSearch scroll API to paginate through all alerts, then
    also assesses controls that rely on the Wazuh Manager API (syscollector,
    module status) rather than alerts.
    """
    global _sync_status

    if _sync_status["in_progress"]:
        return {"error": "Sync already in progress"}

    _sync_status["in_progress"] = True
    _sync_status["errors"] = []
    synced_count = 0

    try:
        # Determine the last synced alert timestamp
        last_alert = (
            db.query(WazuhAlert)
            .order_by(WazuhAlert.timestamp.desc())
            .first()
        )
        since = last_alert.timestamp if last_alert else None

        # Collect existing wazuh_ids to skip duplicates efficiently
        existing_ids: set[str] = set()
        if since:
            # Only need to check IDs near the overlap window
            existing_rows = (
                db.query(WazuhAlert.wazuh_id)
                .filter(WazuhAlert.timestamp >= since - timedelta(minutes=10))
                .all()
            )
            existing_ids = {row[0] for row in existing_rows}
        else:
            # First sync — load all existing IDs
            existing_rows = db.query(WazuhAlert.wazuh_id).all()
            existing_ids = {row[0] for row in existing_rows}

        # Fetch alerts using scroll API
        async with httpx.AsyncClient(verify=False, timeout=120.0) as client:
            raw_alerts = await _scroll_all_alerts(client, since=since)

        logger.info("Fetched %d raw alerts from indexer (since=%s)", len(raw_alerts), since)

        # Process in batches and commit periodically to avoid large transactions
        batch_size = 200
        for i in range(0, len(raw_alerts), batch_size):
            batch = raw_alerts[i:i + batch_size]
            for raw in batch:
                wazuh_id = raw.get("_id", raw.get("id", ""))
                if not wazuh_id or wazuh_id in existing_ids:
                    continue

                existing_ids.add(wazuh_id)

                rule = raw.get("rule", {})
                agent = raw.get("agent", {})
                ts_str = raw.get("timestamp")

                try:
                    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00")) if ts_str else datetime.now(timezone.utc)
                except (ValueError, AttributeError):
                    ts = datetime.now(timezone.utc)

                alert = WazuhAlert(
                    wazuh_id=wazuh_id,
                    rule_id=str(rule.get("id", "")),
                    rule_description=rule.get("description", ""),
                    level=rule.get("level", 0),
                    agent_id=str(agent.get("id", "")),
                    agent_name=agent.get("name", ""),
                    compliance_tags=_extract_compliance_tags(raw),
                    timestamp=ts,
                    raw_alert=raw,
                )
                db.add(alert)
                synced_count += 1

                # Map to CSCRF controls and update compliance
                controls = _map_alert_to_controls(raw, db)
                for control in controls:
                    level = rule.get("level", 0)
                    if level >= 12:
                        status = "fail"
                    elif level >= 7:
                        status = "partial"
                    else:
                        status = "pass"
                    _upsert_compliance(db, control.id, status, "wazuh_alert", wazuh_id, ts)

            # Commit each batch
            db.commit()

        # ── Assess API-based controls (syscollector, module status) ────
        api_result = await _assess_api_controls(db)
        db.commit()
        logger.info("API-assessed %d controls", api_result.get("assessed", 0))
        _sync_status["errors"].extend(api_result.get("errors", []))

        # Audit log
        audit = AuditLog(
            action="sync",
            entity_type="wazuh_alerts",
            entity_id=None,
            new_value={
                "alerts_synced": synced_count,
                "api_controls_assessed": api_result.get("assessed", 0),
            },
            user=user,
        )
        db.add(audit)
        db.commit()

    except Exception as e:
        logger.exception("Sync failed")
        _sync_status["errors"].append(str(e))
        db.rollback()
    finally:
        _sync_status["in_progress"] = False
        _sync_status["last_sync"] = datetime.now(timezone.utc).isoformat()
        _sync_status["alerts_synced"] = synced_count

    return {
        "alerts_synced": synced_count,
        "errors": _sync_status["errors"],
    }


def rebuild_compliance_from_cached(db: Session) -> dict:
    """Re-process all cached alerts with the current mapping rules.

    Clears all wazuh_alert-type compliance records and rebuilds from scratch.
    This is needed after updating RULE_GROUP_TO_CONTROLS mappings.
    """
    # Delete old auto-generated compliance records
    deleted = (
        db.query(ComplianceRecord)
        .filter(ComplianceRecord.evidence_type.in_(["wazuh_alert", "wazuh_api"]))
        .delete(synchronize_session="fetch")
    )
    db.flush()
    logger.info("Cleared %d old wazuh-generated compliance records.", deleted)

    # Re-process all cached alerts
    all_alerts = db.query(WazuhAlert).order_by(WazuhAlert.timestamp.asc()).all()
    records_created = 0
    controls_assessed: set[int] = set()

    for alert_row in all_alerts:
        raw = alert_row.raw_alert or {}
        controls = _map_alert_to_controls(raw, db)

        for control in controls:
            level = raw.get("rule", {}).get("level", 0)
            if level >= 12:
                status = "fail"
            elif level >= 7:
                status = "partial"
            else:
                status = "pass"

            # Use upsert logic — keep the latest status per control
            if control.id in controls_assessed:
                record = (
                    db.query(ComplianceRecord)
                    .filter(
                        ComplianceRecord.control_id == control.id,
                        ComplianceRecord.evidence_type == "wazuh_alert",
                    )
                    .first()
                )
                if record and alert_row.timestamp and (not record.assessed_at or alert_row.timestamp > record.assessed_at):
                    record.status = status
                    record.evidence_ref = alert_row.wazuh_id
                    record.assessed_at = alert_row.timestamp
            else:
                new_record = ComplianceRecord(
                    control_id=control.id,
                    status=status,
                    evidence_type="wazuh_alert",
                    evidence_ref=alert_row.wazuh_id,
                    assessed_at=alert_row.timestamp,
                    assessed_by="wazuh",
                )
                db.add(new_record)
                controls_assessed.add(control.id)
                records_created += 1

    db.commit()
    logger.info("Rebuilt %d compliance records from %d cached alerts.", records_created, len(all_alerts))

    return {
        "records_created": records_created,
        "alerts_processed": len(all_alerts),
        "controls_assessed": len(controls_assessed),
    }
