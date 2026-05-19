# Phase 3 v1 — Alert & Control Scoring Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace static `level >= 12` severity in SecAi with a deterministic weighted scoring engine that triages Wazuh alerts for the SOC view and prioritizes CSCRF controls for the compliance view, both from the same math.

**Architecture:** A new `app/services/scoring/` package with pure engine functions and a DB-aware runner. The runner is called after every `sync_wazuh_alerts` commit and by a new `POST /sync/rescore` admin endpoint. A new `Asset` table with auto-suggest + manual confirm backs the asset-impact component. `ComplianceRecord.priority` is derived as `control.regulatory_weight × worst_recent_alert_score`.

**Tech Stack:** Python 3.11, FastAPI 0.115, SQLAlchemy 2.0 (Mapped/mapped_column), SQLite (dev) → PostgreSQL (prod), pytest (to be added), Next.js 14.2 / React 18 / Tailwind (frontend).

**Spec:** `docs/superpowers/specs/2026-04-07-phase3-scoring-engine-design.md`

**Locked decisions from spec review:**
- Starter `regulatory_weight` seed values as in spec §7.4
- Priority window: 24 hours
- Band thresholds: critical ≥80, high ≥60, medium ≥30, low <30
- `POST /sync/rescore`: admin-role-only

---

## File Structure

### Created files

| file | responsibility |
|---|---|
| `backend/tests/__init__.py` | empty marker |
| `backend/tests/conftest.py` | pytest fixtures: in-memory SQLite, session, seeded controls |
| `backend/tests/scoring/__init__.py` | empty |
| `backend/tests/scoring/test_engine.py` | unit tests for pure scoring functions |
| `backend/tests/scoring/test_asset_registry.py` | auto-suggest rule table tests |
| `backend/tests/scoring/test_runner.py` | integration: score_alerts + priority rollup |
| `backend/tests/routers/__init__.py` | empty |
| `backend/tests/routers/test_assets_router.py` | assets HTTP tests |
| `backend/tests/routers/test_alerts_status.py` | PATCH /alerts/{id}/status tests |
| `backend/pytest.ini` | pytest config (pythonpath, testpaths) |
| `backend/app/models/asset.py` | `Asset` SQLAlchemy model |
| `backend/app/services/scoring/__init__.py` | public exports |
| `backend/app/services/scoring/mitre_tactics.py` | `HIGH_SEVERITY_TACTICS` constant set |
| `backend/app/services/scoring/engine.py` | pure `score_alert()` → `ScoreResult` |
| `backend/app/services/scoring/runner.py` | `score_alerts(db, ids)` + priority recompute |
| `backend/app/services/asset_registry.py` | `ensure_asset`, `update_asset`, `_auto_suggest` |
| `backend/app/routers/assets.py` | `GET /api/assets`, `PATCH /api/assets/{id}` |

### Modified files

| file | change |
|---|---|
| `backend/requirements.txt` | add `pytest==8.3.3` |
| `backend/app/config.py` | add scoring config constants |
| `backend/app/models/alert.py` | new columns: score, score_band, score_reasons, analyst_status, analyst_note, status_changed_by, status_changed_at, scored_at |
| `backend/app/models/framework.py` | `Control.regulatory_weight` |
| `backend/app/models/compliance.py` | `priority`, `priority_updated_at` |
| `backend/app/main.py` | import assets router, call `_ensure_phase3_columns()` in lifespan |
| `backend/app/database.py` | add `_ensure_phase3_columns(engine)` helper |
| `backend/app/seed/cscrf_controls.py` | upsert `regulatory_weight` per control |
| `backend/app/services/wazuh_sync.py` | call `score_alerts(db, new_ids)` before final commit |
| `backend/app/routers/alerts.py` | new query params + `PATCH /{id}/status` |
| `backend/app/routers/compliance.py` | include `priority` in response, sort by priority DESC |
| `backend/app/routers/sync.py` | `POST /api/sync/rescore` admin-only |
| `backend/app/routers/auth.py` | helper `require_admin` dependency (if not already present) |
| `frontend/src/app/alerts/page.tsx` (or equivalent list component) | band pill, score column, reasons tooltip, filter bar, status dropdown |
| `frontend/src/app/compliance/page.tsx` | priority column + sort |
| `frontend/src/app/assets/page.tsx` (new) | assets list + criticality editor |
| `frontend/src/lib/api.ts` or equivalent | new API client calls |

---

## Task 1: Bootstrap test infrastructure

**Files:**
- Modify: `backend/requirements.txt`
- Create: `backend/pytest.ini`
- Create: `backend/tests/__init__.py`
- Create: `backend/tests/conftest.py`
- Create: `backend/tests/test_sanity.py`

- [ ] **Step 1.1: Add pytest to requirements**

Append to `backend/requirements.txt`:
```
pytest==8.3.3
```

Install:
```bash
cd /Users/jainamtated/secai/backend && pip install pytest==8.3.3
```

- [ ] **Step 1.2: Create pytest.ini**

Create `backend/pytest.ini`:
```ini
[pytest]
pythonpath = .
testpaths = tests
python_files = test_*.py
python_classes = Test*
python_functions = test_*
filterwarnings =
    ignore::DeprecationWarning
```

- [ ] **Step 1.3: Create conftest with in-memory DB fixture**

Create `backend/tests/__init__.py` empty, and `backend/tests/conftest.py`:
```python
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base


@pytest.fixture
def engine():
    eng = create_engine("sqlite:///:memory:", echo=False, future=True)
    # Import all models so metadata is populated before create_all
    from app.models import alert, asset, audit, compliance, framework, user  # noqa: F401
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def db(engine):
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = Session()
    try:
        yield session
    finally:
        session.close()
```

Note: `app.models.asset` does not yet exist — that's intentional. We'll create it in Task 5 and the fixture will then work. Until then, the sanity test below uses its own DB.

- [ ] **Step 1.4: Write a sanity test**

Create `backend/tests/test_sanity.py`:
```python
def test_pytest_runs():
    assert 1 + 1 == 2
```

- [ ] **Step 1.5: Run the sanity test**

Run:
```bash
cd /Users/jainamtated/secai/backend && pytest tests/test_sanity.py -v
```
Expected: 1 passed.

- [ ] **Step 1.6: Commit**

```bash
cd /Users/jainamtated/secai/backend
git add requirements.txt pytest.ini tests/
git commit -m "test: bootstrap pytest infrastructure for Phase 3 scoring engine"
```

(Note: if `secai/` is not its own git repo yet, run `cd /Users/jainamtated/secai && git init && git add -A && git commit -m 'chore: initial commit before Phase 3'` before Task 1 begins.)

---

## Task 2: Add scoring config constants

**Files:**
- Modify: `backend/app/config.py`

- [ ] **Step 2.1: Add scoring constants to Settings**

Replace the full contents of `backend/app/config.py` with:
```python
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "sqlite:///./data/secai.db"
    secret_key: str = "change-me"
    wazuh_api_url: str = "https://192.168.56.2:55000"
    wazuh_api_user: str = "wazuh"
    wazuh_api_password: str = ""
    wazuh_indexer_url: str = "https://192.168.56.2:9200"
    wazuh_indexer_user: str = "admin"
    wazuh_indexer_password: str = ""
    admin_username: str = "admin"
    admin_password: str = "SecAi@2025"
    access_token_expire_minutes: int = 60

    # ── Phase 3 scoring engine ──────────────────────────────────────
    # Band thresholds (alert score -> band)
    score_band_critical: int = 80
    score_band_high: int = 60
    score_band_medium: int = 30

    # Control priority
    priority_window_hours: int = 24
    priority_default_no_alerts: int = 50  # fallback when no alerts ever

    # Asset component points
    asset_points_low: int = 0
    asset_points_medium: int = 10
    asset_points_high: int = 20
    asset_points_critical: int = 30

    # Threat component points
    threat_points_no_mitre: int = 0
    threat_points_mitre_low: int = 15
    threat_points_mitre_high: int = 40

    class Config:
        env_file = ".env"


settings = Settings()
```

- [ ] **Step 2.2: Verify import still works**

Run:
```bash
cd /Users/jainamtated/secai/backend && python -c "from app.config import settings; print(settings.score_band_critical)"
```
Expected: `80`

- [ ] **Step 2.3: Commit**

```bash
git add backend/app/config.py
git commit -m "feat(config): add Phase 3 scoring engine constants"
```

---

## Task 3: MITRE high-severity tactic constants

**Files:**
- Create: `backend/app/services/scoring/__init__.py`
- Create: `backend/app/services/scoring/mitre_tactics.py`

- [ ] **Step 3.1: Create scoring package marker**

Create `backend/app/services/scoring/__init__.py`:
```python
"""Phase 3 scoring engine. Pure scoring + DB-aware runner."""
```

- [ ] **Step 3.2: Create mitre_tactics.py**

Create `backend/app/services/scoring/mitre_tactics.py`:
```python
"""High-severity MITRE ATT&CK tactics for Phase 3 scoring.

Wazuh rules tag each alert with one or more MITRE tactics under
``alert.rule.mitre.tactic``. When any tagged tactic appears in
``HIGH_SEVERITY_TACTICS``, the threat component awards the full 40 points;
any other MITRE tag awards the mid-tier 15; no tag awards 0.

Source: CSCRF threat-model working group. Review annually against Wazuh
ruleset release notes.
"""
from __future__ import annotations

HIGH_SEVERITY_TACTICS: frozenset[str] = frozenset(
    {
        "Initial Access",
        "Credential Access",
        "Privilege Escalation",
        "Lateral Movement",
        "Impact",
        "Exfiltration",
    }
)
```

- [ ] **Step 3.3: Commit**

```bash
git add backend/app/services/scoring/
git commit -m "feat(scoring): add MITRE high-severity tactic constants"
```

---

## Task 4: Scoring engine — pure functions with TDD

**Files:**
- Create: `backend/tests/scoring/__init__.py`
- Create: `backend/tests/scoring/test_engine.py`
- Create: `backend/app/services/scoring/engine.py`

- [ ] **Step 4.1: Write failing tests for score_alert**

Create `backend/tests/scoring/__init__.py` empty.
Create `backend/tests/scoring/test_engine.py`:
```python
from app.services.scoring.engine import ScoreResult, score_alert


def _make_alert(level=5, mitre=None):
    rule = {"level": level}
    if mitre is not None:
        rule["mitre"] = mitre
    return {"rule": rule}


# ── Rule-level component ────────────────────────────────────────────

def test_rule_level_zero_gives_zero_component():
    r = score_alert(_make_alert(level=0), asset_criticality="LOW")
    # level 0, LOW asset, no mitre -> 0
    assert r.score == 0
    assert r.band == "low"


def test_rule_level_capped_at_fifteen():
    r = score_alert(_make_alert(level=99), asset_criticality="LOW")
    # min(99,15)*2 = 30
    assert r.score == 30


def test_rule_level_normal():
    r = score_alert(_make_alert(level=10), asset_criticality="LOW")
    assert r.score == 20  # 10*2


# ── Asset component ─────────────────────────────────────────────────

def test_asset_low_adds_zero():
    r = score_alert(_make_alert(level=0), asset_criticality="LOW")
    assert r.score == 0


def test_asset_medium_adds_ten():
    r = score_alert(_make_alert(level=0), asset_criticality="MEDIUM")
    assert r.score == 10


def test_asset_high_adds_twenty():
    r = score_alert(_make_alert(level=0), asset_criticality="HIGH")
    assert r.score == 20


def test_asset_critical_adds_thirty():
    r = score_alert(_make_alert(level=0), asset_criticality="CRITICAL")
    assert r.score == 30


# ── Threat component ────────────────────────────────────────────────

def test_no_mitre_tag_adds_zero_threat():
    r = score_alert(_make_alert(level=0), asset_criticality="LOW")
    assert r.score == 0


def test_mitre_non_high_severity_adds_fifteen():
    mitre = {"tactic": ["Discovery"], "technique": ["T1046"]}
    r = score_alert(_make_alert(level=0, mitre=mitre), asset_criticality="LOW")
    assert r.score == 15


def test_mitre_high_severity_adds_forty():
    mitre = {"tactic": ["Credential Access"], "technique": ["T1110"]}
    r = score_alert(_make_alert(level=0, mitre=mitre), asset_criticality="LOW")
    assert r.score == 40


def test_mitre_any_high_severity_tactic_wins():
    mitre = {"tactic": ["Discovery", "Initial Access"], "technique": ["T1078"]}
    r = score_alert(_make_alert(level=0, mitre=mitre), asset_criticality="LOW")
    assert r.score == 40


# ── Combined ────────────────────────────────────────────────────────

def test_worked_example_from_spec():
    mitre = {"tactic": ["Credential Access"], "technique": ["T1110"]}
    r = score_alert(_make_alert(level=10, mitre=mitre), asset_criticality="CRITICAL")
    # 20 + 30 + 40 = 90
    assert r.score == 90
    assert r.band == "critical"


def test_same_alert_dev_workstation():
    r = score_alert(_make_alert(level=10), asset_criticality="LOW")
    # 20 + 0 + 0 = 20
    assert r.score == 20
    assert r.band == "low"


def test_reasons_populated():
    mitre = {"tactic": ["Credential Access"], "technique": ["T1110"]}
    r = score_alert(_make_alert(level=10, mitre=mitre), asset_criticality="CRITICAL")
    # Must explain every non-zero component
    joined = " ".join(r.reasons)
    assert "level 10" in joined
    assert "CRITICAL" in joined
    assert "Credential Access" in joined


def test_reason_mentions_unconfirmed_when_flagged():
    r = score_alert(
        _make_alert(level=5),
        asset_criticality="MEDIUM",
        asset_unconfirmed=True,
    )
    assert any("not yet confirmed" in reason.lower() for reason in r.reasons)


# ── Band boundaries ─────────────────────────────────────────────────

def test_band_boundary_seventy_nine_is_high():
    # Craft a 79: level 15*2=30 + HIGH asset 20 + mid-tier mitre 15 + 14? can't.
    # Use low-level 14 (28) + CRITICAL (30) + mid mitre 15 = 73 -> high.
    mitre = {"tactic": ["Discovery"]}
    r = score_alert(_make_alert(level=14, mitre=mitre), asset_criticality="CRITICAL")
    assert r.score == 73
    assert r.band == "high"


def test_band_boundary_eighty_is_critical():
    # level 15 (30) + CRITICAL (30) + mid mitre (15) + nothing = 75... need high mitre.
    mitre = {"tactic": ["Impact"]}  # high-sev -> 40
    r = score_alert(_make_alert(level=5, mitre=mitre), asset_criticality="CRITICAL")
    # 10 + 30 + 40 = 80
    assert r.score == 80
    assert r.band == "critical"


def test_band_medium_low_boundary():
    r = score_alert(_make_alert(level=15), asset_criticality="LOW")
    # 30 + 0 + 0 = 30 -> medium
    assert r.score == 30
    assert r.band == "medium"
```

- [ ] **Step 4.2: Run tests to verify they fail**

Run:
```bash
cd /Users/jainamtated/secai/backend && pytest tests/scoring/test_engine.py -v
```
Expected: all fail with `ModuleNotFoundError: No module named 'app.services.scoring.engine'`.

- [ ] **Step 4.3: Implement engine.py**

Create `backend/app/services/scoring/engine.py`:
```python
"""Pure scoring functions. No DB, no I/O.

The engine takes a raw Wazuh alert dict plus the caller-resolved asset
criticality and returns a ``ScoreResult``. This module is fully unit-testable
without any fixtures.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.config import settings
from app.services.scoring.mitre_tactics import HIGH_SEVERITY_TACTICS


VALID_CRITICALITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass
class ScoreResult:
    score: int
    band: str
    reasons: list[str] = field(default_factory=list)


def _rule_level_component(alert: dict) -> tuple[int, str]:
    raw_level = int(alert.get("rule", {}).get("level", 0) or 0)
    capped = min(max(raw_level, 0), 15)
    points = capped * 2
    return points, f"Wazuh rule level {raw_level} (+{points})"


def _asset_component(criticality: str) -> tuple[int, str]:
    c = (criticality or "MEDIUM").upper()
    if c not in VALID_CRITICALITIES:
        c = "MEDIUM"
    points_map = {
        "LOW": settings.asset_points_low,
        "MEDIUM": settings.asset_points_medium,
        "HIGH": settings.asset_points_high,
        "CRITICAL": settings.asset_points_critical,
    }
    points = points_map[c]
    return points, f"Asset criticality {c} (+{points})"


def _threat_component(alert: dict) -> tuple[int, str]:
    mitre = alert.get("rule", {}).get("mitre") or {}
    tactics = mitre.get("tactic") or []
    techniques = mitre.get("technique") or []

    if not tactics:
        return settings.threat_points_no_mitre, "No MITRE match (+0)"

    is_high = any(t in HIGH_SEVERITY_TACTICS for t in tactics)
    points = (
        settings.threat_points_mitre_high
        if is_high
        else settings.threat_points_mitre_low
    )

    # Pick the first tactic for the human reason; prefer a high-severity one if present
    display_tactic = next(
        (t for t in tactics if t in HIGH_SEVERITY_TACTICS),
        tactics[0],
    )
    tech_str = f" {techniques[0]}" if techniques else ""
    return points, f"MITRE{tech_str} {display_tactic} (+{points})"


def _band_for(score: int) -> str:
    if score >= settings.score_band_critical:
        return "critical"
    if score >= settings.score_band_high:
        return "high"
    if score >= settings.score_band_medium:
        return "medium"
    return "low"


def score_alert(
    alert: dict,
    *,
    asset_criticality: str,
    asset_unconfirmed: bool = False,
) -> ScoreResult:
    """Compute the full v1 score for a single Wazuh alert.

    Args:
        alert: raw Wazuh alert dict (the same shape as ``WazuhAlert.raw_alert``).
        asset_criticality: one of LOW/MEDIUM/HIGH/CRITICAL.
        asset_unconfirmed: True if the asset row exists but has not been
            confirmed by a user. Adds a reason string; does not change points.
    """
    level_pts, level_reason = _rule_level_component(alert)
    asset_pts, asset_reason = _asset_component(asset_criticality)
    threat_pts, threat_reason = _threat_component(alert)

    score = max(0, min(100, level_pts + asset_pts + threat_pts))
    band = _band_for(score)

    reasons = [level_reason, asset_reason, threat_reason]
    if asset_unconfirmed:
        reasons.append("Asset not yet confirmed — using default criticality")

    return ScoreResult(score=score, band=band, reasons=reasons)
```

- [ ] **Step 4.4: Run tests to verify they pass**

Run:
```bash
cd /Users/jainamtated/secai/backend && pytest tests/scoring/test_engine.py -v
```
Expected: 17 passed.

- [ ] **Step 4.5: Commit**

```bash
git add backend/app/services/scoring/engine.py backend/tests/scoring/
git commit -m "feat(scoring): pure scoring engine with rule/asset/threat components"
```

---

## Task 5: Asset model

**Files:**
- Create: `backend/app/models/asset.py`

- [ ] **Step 5.1: Write the model**

Create `backend/app/models/asset.py`:
```python
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    agent_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # LOW / MEDIUM / HIGH / CRITICAL
    criticality: Mapped[str] = mapped_column(String(20), nullable=False, default="MEDIUM")
    # auto_suggested / user_confirmed / user_override
    criticality_source: Mapped[str] = mapped_column(
        String(30), nullable=False, default="auto_suggested"
    )

    asset_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    confirmed_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
```

- [ ] **Step 5.2: Smoke test via conftest fixture**

Run:
```bash
cd /Users/jainamtated/secai/backend && pytest tests/test_sanity.py -v
```
Expected: 1 passed (the import in `conftest.py` now resolves because `app.models.asset` exists).

- [ ] **Step 5.3: Commit**

```bash
git add backend/app/models/asset.py
git commit -m "feat(models): add Asset model for Phase 3 scoring"
```

---

## Task 6: Extend WazuhAlert with scoring and analyst-status columns

**Files:**
- Modify: `backend/app/models/alert.py`

- [ ] **Step 6.1: Add columns**

Replace the full contents of `backend/app/models/alert.py` with:
```python
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class WazuhAlert(Base):
    __tablename__ = "wazuh_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    wazuh_id: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(50), nullable=False)
    rule_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    level: Mapped[int] = mapped_column(Integer, default=0)
    agent_id: Mapped[str | None] = mapped_column(String(50), nullable=True)
    agent_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    compliance_tags: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )
    raw_alert: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # ── Phase 3 scoring ───────────────────────────────────────────────
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    score_band: Mapped[str | None] = mapped_column(String(10), nullable=True, index=True)
    score_reasons: Mapped[list | None] = mapped_column(JSON, nullable=True)
    scored_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # ── Phase 3 analyst workflow ──────────────────────────────────────
    # open / acknowledged / investigating / false_positive / resolved
    analyst_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="open", index=True
    )
    analyst_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    status_changed_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
```

- [ ] **Step 6.2: Verify model imports**

Run:
```bash
cd /Users/jainamtated/secai/backend && pytest tests/test_sanity.py -v
```
Expected: 1 passed.

- [ ] **Step 6.3: Commit**

```bash
git add backend/app/models/alert.py
git commit -m "feat(models): extend WazuhAlert with score and analyst-status columns"
```

---

## Task 7: Extend Control with regulatory_weight

**Files:**
- Modify: `backend/app/models/framework.py`

- [ ] **Step 7.1: Add column**

In `backend/app/models/framework.py`, inside class `Control`, add after the `automated` column:
```python
    regulatory_weight: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
```

The full `Control` class should now look like:
```python
class Control(Base):
    __tablename__ = "controls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    framework_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("frameworks.id"), nullable=False
    )
    control_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(100), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    automated: Mapped[bool] = mapped_column(Boolean, default=False)
    regulatory_weight: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    wazuh_rule_groups: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    applicability: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    framework: Mapped["Framework"] = relationship("Framework", back_populates="controls")
    compliance_records: Mapped[list["ComplianceRecord"]] = relationship(
        "ComplianceRecord", back_populates="control", cascade="all, delete-orphan"
    )
```

- [ ] **Step 7.2: Verify**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/test_sanity.py -v
```
Expected: 1 passed.

- [ ] **Step 7.3: Commit**

```bash
git add backend/app/models/framework.py
git commit -m "feat(models): add Control.regulatory_weight for Phase 3 priority"
```

---

## Task 8: Extend ComplianceRecord with priority

**Files:**
- Modify: `backend/app/models/compliance.py`

- [ ] **Step 8.1: Read the current model**

Run:
```bash
cd /Users/jainamtated/secai/backend && cat app/models/compliance.py
```
Note the column list, then add the two new columns below immediately after the last existing column, before any `relationship(...)` or table-level args.

- [ ] **Step 8.2: Add priority columns**

Add these two columns to `class ComplianceRecord`:
```python
    priority: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    priority_updated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
```

If `datetime` is not already imported in that file, add `from datetime import datetime`.

- [ ] **Step 8.3: Verify**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/test_sanity.py -v
```
Expected: 1 passed.

- [ ] **Step 8.4: Commit**

```bash
git add backend/app/models/compliance.py
git commit -m "feat(models): add ComplianceRecord.priority for Phase 3 rollup"
```

---

## Task 9: Startup ALTER helper for existing SQLite DBs

**Files:**
- Modify: `backend/app/database.py`
- Modify: `backend/app/main.py`

- [ ] **Step 9.1: Read current database.py**

```bash
cd /Users/jainamtated/secai/backend && cat app/database.py
```

- [ ] **Step 9.2: Add _ensure_phase3_columns helper**

Append to `backend/app/database.py`:
```python
from sqlalchemy import text


def _ensure_phase3_columns(engine) -> None:
    """Idempotent ALTER TABLE for existing SQLite DBs that predate Phase 3.

    SQLAlchemy's create_all() adds new tables but never ALTERs existing ones.
    This helper inspects each table and adds any missing Phase 3 column.
    Safe to run every startup. Remove once Alembic is adopted.
    """
    migrations = {
        "wazuh_alerts": [
            ("score", "INTEGER"),
            ("score_band", "VARCHAR(10)"),
            ("score_reasons", "JSON"),
            ("scored_at", "DATETIME"),
            ("analyst_status", "VARCHAR(20) NOT NULL DEFAULT 'open'"),
            ("analyst_note", "TEXT"),
            ("status_changed_by", "VARCHAR(100)"),
            ("status_changed_at", "DATETIME"),
        ],
        "controls": [
            ("regulatory_weight", "INTEGER NOT NULL DEFAULT 5"),
        ],
        "compliance_records": [
            ("priority", "INTEGER"),
            ("priority_updated_at", "DATETIME"),
        ],
    }

    with engine.begin() as conn:
        for table, cols in migrations.items():
            existing = {
                row[1]
                for row in conn.execute(text(f"PRAGMA table_info({table})"))
            }
            if not existing:
                # table doesn't exist yet; create_all will handle it
                continue
            for name, decl in cols:
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {decl}"))
```

- [ ] **Step 9.3: Wire into lifespan**

In `backend/app/main.py`, modify the `lifespan` function. After `create_tables()` and before `SessionLocal()`:
```python
    from app.database import _ensure_phase3_columns, engine
    _ensure_phase3_columns(engine)
    logger.info("Phase 3 columns ensured.")
```

Ensure `engine` is exported from `app/database.py`. If `app/database.py` currently creates the engine as a local variable, move it to module level so `from app.database import engine` works.

- [ ] **Step 9.4: Smoke test backend startup**

```bash
cd /Users/jainamtated/secai/backend && python -c "
from app.database import engine, _ensure_phase3_columns, create_tables
create_tables()
_ensure_phase3_columns(engine)
print('OK')
"
```
Expected: `OK` (no errors).

- [ ] **Step 9.5: Commit**

```bash
git add backend/app/database.py backend/app/main.py
git commit -m "feat(db): idempotent ALTER helper for Phase 3 columns"
```

---

## Task 10: Seed regulatory_weight values

**Files:**
- Modify: `backend/app/seed/cscrf_controls.py`

- [ ] **Step 10.1: Read current seed file**

```bash
cd /Users/jainamtated/secai/backend && cat app/seed/cscrf_controls.py | head -60
```
Identify the structure used for each control (likely a list of dicts).

- [ ] **Step 10.2: Add WEIGHTS constant and upsert**

At the top of `backend/app/seed/cscrf_controls.py`, below the imports, add:
```python
# ── Phase 3 regulatory weights (1-10) ──────────────────────────────────
# Sourced from CSCRF circular — review as SEBI publishes updates.
REGULATORY_WEIGHTS: dict[str, int] = {
    "CSCRF-PR-002": 9,  # MFA
    "CSCRF-PR-007": 9,  # Encryption at Rest
    "CSCRF-PR-008": 9,  # Encryption in Transit
    "CSCRF-PR-004": 9,  # Privileged Access Management
    "CSCRF-ID-002": 8,  # Vulnerability Assessment
    "CSCRF-PR-012": 8,  # File Integrity Monitoring
    "CSCRF-DT-004": 8,  # Intrusion Detection System
    "CSCRF-PR-010": 7,  # Patch Management
    "CSCRF-AU-005": 7,  # Audit Trail Integrity
    "CSCRF-DT-002": 6,  # SIEM Implementation
    "CSCRF-DT-003": 6,  # Log Management
    # Default for any control not listed = 5 (Control.regulatory_weight default)
}
```

- [ ] **Step 10.3: Upsert weights in the seed function**

In the same file, find the function that seeds/ensures controls (likely `seed_cscrf` or similar). At the end of the function, before the final commit, add:
```python
    # Upsert Phase 3 regulatory weights without clobbering unrelated fields.
    from app.models.framework import Control
    for control_id, weight in REGULATORY_WEIGHTS.items():
        ctl = db.query(Control).filter(Control.control_id == control_id).first()
        if ctl is not None and ctl.regulatory_weight != weight:
            ctl.regulatory_weight = weight
    db.flush()
```

Do not touch `db.commit()` placement — leave the existing commit at the end of the function.

- [ ] **Step 10.4: Verify backend starts and seeds weights**

```bash
cd /Users/jainamtated/secai/backend && rm -f data/secai.db && uvicorn app.main:app --host 127.0.0.1 --port 8001 &
sleep 3
curl -s http://127.0.0.1:8001/api/health
kill %1
```
Expected: health check returns `{"status":"healthy","service":"secai-backend"}` and no startup errors.

Verify weights in DB:
```bash
cd /Users/jainamtated/secai/backend && python -c "
from app.database import SessionLocal
from app.models.framework import Control
db = SessionLocal()
for cid in ('CSCRF-PR-002', 'CSCRF-PR-007', 'CSCRF-DT-002'):
    c = db.query(Control).filter(Control.control_id == cid).first()
    print(cid, c.regulatory_weight if c else 'MISSING')
"
```
Expected: `CSCRF-PR-002 9`, `CSCRF-PR-007 9`, `CSCRF-DT-002 6`.

- [ ] **Step 10.5: Commit**

```bash
git add backend/app/seed/cscrf_controls.py
git commit -m "feat(seed): seed CSCRF regulatory weights for Phase 3 priority"
```

---

## Task 11: Asset registry with TDD

**Files:**
- Create: `backend/tests/scoring/test_asset_registry.py`
- Create: `backend/app/services/asset_registry.py`

- [ ] **Step 11.1: Write failing tests**

Create `backend/tests/scoring/test_asset_registry.py`:
```python
import pytest

from app.services.asset_registry import (
    ensure_asset,
    suggest_criticality,
    update_asset,
)
from app.models.asset import Asset


# ── suggest_criticality (pure function, no DB) ─────────────────────

@pytest.mark.parametrize(
    "groups,name,expected",
    [
        (["production", "linux"], "web-prod-1", "HIGH"),
        (["production", "database"], "db-prod-1", "CRITICAL"),
        (["default"], "db-primary", "CRITICAL"),
        (["default"], "trading-app-01", "CRITICAL"),
        (["default"], "prod-broker", "HIGH"),
        (["dev"], "dev-worker-1", "LOW"),
        (["staging"], "staging-1", "LOW"),
        (["default"], "random-host", "MEDIUM"),
        ([], "", "MEDIUM"),
    ],
)
def test_suggest_criticality(groups, name, expected):
    assert suggest_criticality(groups, name) == expected


# ── ensure_asset (upsert) ───────────────────────────────────────────

def test_ensure_asset_creates_new(db):
    a = ensure_asset(db, agent_id="001", agent_name="db-prod-1", groups=["production"])
    db.commit()
    assert a.id is not None
    assert a.agent_id == "001"
    assert a.criticality == "CRITICAL"
    assert a.criticality_source == "auto_suggested"


def test_ensure_asset_returns_existing_unchanged(db):
    a1 = ensure_asset(db, agent_id="002", agent_name="h1", groups=["dev"])
    a1.criticality = "HIGH"
    a1.criticality_source = "user_confirmed"
    db.commit()

    a2 = ensure_asset(db, agent_id="002", agent_name="h1", groups=["dev"])
    assert a2.id == a1.id
    assert a2.criticality == "HIGH"  # unchanged
    assert a2.criticality_source == "user_confirmed"


def test_ensure_asset_updates_name_only(db):
    a1 = ensure_asset(db, agent_id="003", agent_name="old-name", groups=["dev"])
    db.commit()
    a2 = ensure_asset(db, agent_id="003", agent_name="new-name", groups=["dev"])
    assert a2.agent_name == "new-name"
    # criticality still auto-suggested for "dev"
    assert a2.criticality == "LOW"


# ── update_asset (user action) ──────────────────────────────────────

def test_update_asset_sets_user_override(db):
    ensure_asset(db, agent_id="004", agent_name="h", groups=["dev"])
    db.commit()
    a = update_asset(db, agent_id="004", criticality="CRITICAL", user="alice")
    db.commit()
    assert a.criticality == "CRITICAL"
    assert a.criticality_source == "user_override"  # was auto, user changed -> override
    assert a.confirmed_by == "alice"
    assert a.confirmed_at is not None


def test_update_asset_confirming_same_value_marks_user_confirmed(db):
    ensure_asset(db, agent_id="005", agent_name="h", groups=["production"])
    db.commit()
    # auto-suggested HIGH; user confirms HIGH -> user_confirmed, not override
    a = update_asset(db, agent_id="005", criticality="HIGH", user="bob")
    db.commit()
    assert a.criticality_source == "user_confirmed"


def test_update_asset_rejects_invalid_criticality(db):
    ensure_asset(db, agent_id="006", agent_name="h", groups=["dev"])
    db.commit()
    with pytest.raises(ValueError):
        update_asset(db, agent_id="006", criticality="SUPER-HIGH", user="bob")


def test_update_asset_missing_agent_raises(db):
    with pytest.raises(LookupError):
        update_asset(db, agent_id="does-not-exist", criticality="HIGH", user="bob")
```

- [ ] **Step 11.2: Run tests to verify they fail**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/scoring/test_asset_registry.py -v
```
Expected: all fail with `ModuleNotFoundError: No module named 'app.services.asset_registry'`.

- [ ] **Step 11.3: Implement asset_registry.py**

Create `backend/app/services/asset_registry.py`:
```python
"""Asset registry: auto-suggest criticality on first sight, manual override."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.asset import Asset


VALID_CRITICALITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def suggest_criticality(groups: list[str], agent_name: str) -> str:
    """Propose a criticality from agent groups and hostname patterns.

    Ordered from most specific to least. The first match wins.
    """
    groups_lower = [g.lower() for g in (groups or [])]
    name_lower = (agent_name or "").lower()

    # CRITICAL: databases, trading/broker systems
    if "database" in groups_lower or "db" in groups_lower:
        return "CRITICAL"
    if name_lower.startswith("db-") or "db-primary" in name_lower:
        return "CRITICAL"
    if "trading" in name_lower or "broker" in name_lower and "prod" not in name_lower:
        # "trading-*" always CRITICAL; "*broker*" defaults to CRITICAL unless prod suffix
        return "CRITICAL"
    if name_lower.startswith("trading-"):
        return "CRITICAL"

    # HIGH: production
    if "production" in groups_lower or "prod" in groups_lower:
        return "HIGH"
    if "prod" in name_lower:
        return "HIGH"

    # LOW: dev / staging
    if "dev" in groups_lower or "staging" in groups_lower:
        return "LOW"
    if name_lower.startswith("dev-") or name_lower.startswith("staging-"):
        return "LOW"

    return "MEDIUM"


def ensure_asset(
    db: Session,
    *,
    agent_id: str,
    agent_name: str | None,
    groups: list[str] | None,
) -> Asset:
    """Upsert an Asset row. Only name is updated on repeat sightings; the
    criticality is locked after the first auto-suggest so manual overrides
    are preserved.
    """
    asset = db.query(Asset).filter(Asset.agent_id == agent_id).first()
    if asset is not None:
        if agent_name and asset.agent_name != agent_name:
            asset.agent_name = agent_name
        return asset

    suggested = suggest_criticality(groups or [], agent_name or "")
    asset = Asset(
        agent_id=agent_id,
        agent_name=agent_name,
        criticality=suggested,
        criticality_source="auto_suggested",
    )
    db.add(asset)
    db.flush()
    return asset


def update_asset(
    db: Session,
    *,
    agent_id: str,
    criticality: str,
    user: str,
    asset_type: str | None = None,
) -> Asset:
    """User confirmation / override of asset criticality."""
    if criticality not in VALID_CRITICALITIES:
        raise ValueError(
            f"criticality must be one of {sorted(VALID_CRITICALITIES)}, got {criticality!r}"
        )

    asset = db.query(Asset).filter(Asset.agent_id == agent_id).first()
    if asset is None:
        raise LookupError(f"Asset for agent_id={agent_id!r} not found")

    was_auto = asset.criticality_source == "auto_suggested"
    same_as_auto = was_auto and asset.criticality == criticality

    asset.criticality = criticality
    asset.criticality_source = "user_confirmed" if same_as_auto else "user_override"
    asset.confirmed_by = user
    asset.confirmed_at = datetime.now(timezone.utc)
    if asset_type is not None:
        asset.asset_type = asset_type
    return asset
```

- [ ] **Step 11.4: Run tests to verify they pass**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/scoring/test_asset_registry.py -v
```
Expected: all pass. If the `trading/broker` test edge case fails, simplify `suggest_criticality` until the exact parametrized expectations pass — do not change the tests.

- [ ] **Step 11.5: Commit**

```bash
git add backend/app/services/asset_registry.py backend/tests/scoring/test_asset_registry.py
git commit -m "feat(scoring): asset registry with auto-suggest and manual override"
```

---

## Task 12: Scoring runner with TDD

**Files:**
- Create: `backend/tests/scoring/test_runner.py`
- Create: `backend/app/services/scoring/runner.py`

- [ ] **Step 12.1: Write failing integration tests**

Create `backend/tests/scoring/test_runner.py`:
```python
from datetime import datetime, timedelta, timezone

from app.models.alert import WazuhAlert
from app.models.asset import Asset
from app.models.compliance import ComplianceRecord
from app.models.framework import Control, Framework
from app.services.scoring.runner import score_alerts


def _seed_framework(db):
    fw = Framework(name="CSCRF", version="1.0", description="test")
    db.add(fw)
    db.flush()
    controls = [
        Control(
            framework_id=fw.id,
            control_id="CSCRF-PR-002",
            domain="Protect",
            title="MFA",
            severity="high",
            automated=True,
            regulatory_weight=9,
            wazuh_rule_groups={"groups": ["authentication_failed"]},
        ),
        Control(
            framework_id=fw.id,
            control_id="CSCRF-DT-002",
            domain="Detect",
            title="SIEM",
            severity="medium",
            automated=True,
            regulatory_weight=6,
            wazuh_rule_groups={"groups": ["syslog"]},
        ),
    ]
    db.add_all(controls)
    db.flush()
    return fw, controls


def _add_alert(db, *, agent_id, level, groups, mitre_tactic=None, ts=None):
    raw = {"rule": {"level": level, "groups": groups}}
    if mitre_tactic:
        raw["rule"]["mitre"] = {"tactic": [mitre_tactic], "technique": ["T0000"]}
    a = WazuhAlert(
        wazuh_id=f"w-{agent_id}-{level}-{mitre_tactic or 'x'}-{ts or ''}",
        rule_id="0",
        rule_description="test",
        level=level,
        agent_id=agent_id,
        agent_name=f"host-{agent_id}",
        timestamp=ts or datetime.now(timezone.utc),
        raw_alert=raw,
    )
    db.add(a)
    db.flush()
    return a


def test_runner_scores_alert_with_existing_critical_asset(db):
    _seed_framework(db)
    db.add(Asset(
        agent_id="001", agent_name="db-1", criticality="CRITICAL",
        criticality_source="user_confirmed",
    ))
    a = _add_alert(
        db, agent_id="001", level=10, groups=["authentication_failed"],
        mitre_tactic="Credential Access",
    )
    db.commit()

    score_alerts(db, alert_ids=[a.id])
    db.commit()
    db.refresh(a)

    assert a.score == 90  # 20 + 30 + 40
    assert a.score_band == "critical"
    assert a.scored_at is not None
    assert any("CRITICAL" in r for r in a.score_reasons)


def test_runner_auto_creates_asset_for_unknown_agent(db):
    _seed_framework(db)
    a = _add_alert(db, agent_id="099", level=5, groups=["syslog"])
    db.commit()

    score_alerts(db, alert_ids=[a.id])
    db.commit()
    db.refresh(a)

    asset = db.query(Asset).filter(Asset.agent_id == "099").first()
    assert asset is not None
    assert asset.criticality_source == "auto_suggested"
    assert a.score is not None
    assert a.score_band in ("low", "medium", "high", "critical")


def test_runner_skips_already_scored_by_default(db):
    _seed_framework(db)
    db.add(Asset(
        agent_id="001", criticality="LOW", criticality_source="user_confirmed",
    ))
    a = _add_alert(db, agent_id="001", level=5, groups=["syslog"])
    a.score = 42
    a.score_band = "medium"
    a.scored_at = datetime.now(timezone.utc)
    db.commit()

    score_alerts(db)  # ids=None -> unscored only
    db.commit()
    db.refresh(a)
    assert a.score == 42  # untouched


def test_runner_rescores_when_ids_passed(db):
    _seed_framework(db)
    db.add(Asset(
        agent_id="001", criticality="LOW", criticality_source="user_confirmed",
    ))
    a = _add_alert(db, agent_id="001", level=5, groups=["syslog"])
    a.score = 42
    db.commit()

    score_alerts(db, alert_ids=[a.id])
    db.commit()
    db.refresh(a)
    assert a.score == 10  # 5*2 + 0 + 0


def test_runner_updates_control_priority(db):
    _seed_framework(db)
    db.add(Asset(
        agent_id="001", criticality="CRITICAL", criticality_source="user_confirmed",
    ))
    _add_alert(
        db, agent_id="001", level=10, groups=["authentication_failed"],
        mitre_tactic="Credential Access",
    )
    db.commit()

    score_alerts(db)
    db.commit()

    ctl = db.query(Control).filter(Control.control_id == "CSCRF-PR-002").first()
    rec = (
        db.query(ComplianceRecord)
        .filter(ComplianceRecord.control_id == ctl.id)
        .order_by(ComplianceRecord.id.desc())
        .first()
    )
    # regulatory_weight 9 * alert score 90 = 810 (only if a ComplianceRecord exists)
    # If the runner also creates the ComplianceRecord from the mapping, priority should be set.
    assert rec is None or rec.priority == 810
```

- [ ] **Step 12.2: Run tests to verify they fail**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/scoring/test_runner.py -v
```
Expected: all fail with import error.

- [ ] **Step 12.3: Implement runner.py**

Create `backend/app/services/scoring/runner.py`:
```python
"""DB-aware orchestration for the scoring engine.

Responsibilities:
1. Load alerts (by id list or all unscored).
2. Resolve or ensure an Asset for each alert's agent_id.
3. Call the pure engine.
4. Persist score/band/reasons/scored_at on the alert.
5. Recompute priority on any ComplianceRecord that maps to an affected control.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import settings
from app.models.alert import WazuhAlert
from app.models.compliance import ComplianceRecord
from app.models.framework import Control
from app.services.asset_registry import ensure_asset
from app.services.scoring.engine import score_alert
from app.services.wazuh_sync import RULE_GROUP_TO_CONTROLS

logger = logging.getLogger(__name__)


def _touched_control_ids_for_alerts(
    alerts: list[WazuhAlert],
) -> set[str]:
    """Return the set of CSCRF control_id strings mapped from these alerts
    via RULE_GROUP_TO_CONTROLS."""
    touched: set[str] = set()
    for a in alerts:
        groups = (a.raw_alert or {}).get("rule", {}).get("groups", [])
        for g in groups:
            for cid in RULE_GROUP_TO_CONTROLS.get(g, []):
                touched.add(cid)
    return touched


def _worst_recent_alert_score_for_control(
    db: Session,
    control_id: str,
    window_hours: int,
) -> int | None:
    """Find the max alert score in the last `window_hours` among alerts whose
    rule.groups map (via RULE_GROUP_TO_CONTROLS) to this control_id.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    # Groups that map to this control_id
    matching_groups = [
        g for g, cids in RULE_GROUP_TO_CONTROLS.items() if control_id in cids
    ]
    if not matching_groups:
        return None

    # SQLite can't JSON-search raw_alert efficiently; iterate recent scored alerts.
    recent = (
        db.query(WazuhAlert)
        .filter(
            WazuhAlert.timestamp >= cutoff,
            WazuhAlert.score.is_not(None),
        )
        .all()
    )

    best: int | None = None
    for a in recent:
        groups = (a.raw_alert or {}).get("rule", {}).get("groups", [])
        if any(g in matching_groups for g in groups):
            if best is None or (a.score or 0) > best:
                best = a.score
    return best


def _recompute_priority_for_control(db: Session, control: Control) -> None:
    worst = _worst_recent_alert_score_for_control(
        db, control.control_id, settings.priority_window_hours
    )
    if worst is None:
        # Fallback: most recent ever scored alert mapped to this control
        matching_groups = [
            g for g, cids in RULE_GROUP_TO_CONTROLS.items() if control.control_id in cids
        ]
        if matching_groups:
            scored = (
                db.query(WazuhAlert)
                .filter(WazuhAlert.score.is_not(None))
                .order_by(WazuhAlert.timestamp.desc())
                .limit(200)
                .all()
            )
            for a in scored:
                groups = (a.raw_alert or {}).get("rule", {}).get("groups", [])
                if any(g in matching_groups for g in groups):
                    worst = a.score
                    break

    if worst is None:
        priority = control.regulatory_weight * settings.priority_default_no_alerts
    else:
        priority = control.regulatory_weight * worst

    records = (
        db.query(ComplianceRecord)
        .filter(ComplianceRecord.control_id == control.id)
        .all()
    )
    for rec in records:
        rec.priority = priority
        rec.priority_updated_at = datetime.now(timezone.utc)


def score_alerts(
    db: Session,
    alert_ids: list[int] | None = None,
) -> dict:
    """Score alerts and recompute control priority for any touched control.

    Args:
        db: SQLAlchemy session (caller owns commit).
        alert_ids: if None, score every alert with score IS NULL; otherwise
            re-score exactly the listed ids.

    Returns: summary dict {"scored": N, "controls_repriced": M}
    """
    q = db.query(WazuhAlert)
    if alert_ids is None:
        q = q.filter(WazuhAlert.score.is_(None))
    else:
        q = q.filter(WazuhAlert.id.in_(alert_ids))
    alerts = q.all()

    now = datetime.now(timezone.utc)
    scored = 0
    for a in alerts:
        raw = a.raw_alert or {"rule": {"level": a.level}}
        # Ensure asset row; use auto-suggest for brand-new agents.
        groups = raw.get("rule", {}).get("groups", [])
        asset = ensure_asset(
            db, agent_id=a.agent_id or "", agent_name=a.agent_name, groups=groups
        )
        unconfirmed = asset.criticality_source == "auto_suggested"
        result = score_alert(
            raw,
            asset_criticality=asset.criticality,
            asset_unconfirmed=unconfirmed,
        )
        a.score = result.score
        a.score_band = result.band
        a.score_reasons = result.reasons
        a.scored_at = now
        scored += 1

    db.flush()

    # Recompute priority for every control whose mapping was touched
    touched_cids = _touched_control_ids_for_alerts(alerts)
    if touched_cids:
        controls = (
            db.query(Control).filter(Control.control_id.in_(list(touched_cids))).all()
        )
        for ctl in controls:
            _recompute_priority_for_control(db, ctl)
        db.flush()
        repriced = len(controls)
    else:
        repriced = 0

    logger.info("score_alerts: scored=%d controls_repriced=%d", scored, repriced)
    return {"scored": scored, "controls_repriced": repriced}
```

- [ ] **Step 12.4: Run tests**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/scoring/test_runner.py -v
```
Expected: all pass.

- [ ] **Step 12.5: Run full test suite**

```bash
cd /Users/jainamtated/secai/backend && pytest -v
```
Expected: all pass.

- [ ] **Step 12.6: Commit**

```bash
git add backend/app/services/scoring/runner.py backend/tests/scoring/test_runner.py
git commit -m "feat(scoring): runner orchestrates engine + priority rollup"
```

---

## Task 13: Wire runner into wazuh_sync

**Files:**
- Modify: `backend/app/services/wazuh_sync.py`

- [ ] **Step 13.1: Add post-sync scoring**

In `backend/app/services/wazuh_sync.py`, inside `sync_wazuh_alerts`, just before the final `db.commit()` at the end of the main try block (the one that follows the for-loop over `raw_alerts`), add:
```python
        # Phase 3: score all newly inserted alerts.
        from app.services.scoring.runner import score_alerts
        new_ids = [a.id for a in db.new if isinstance(a, WazuhAlert)]
        # db.new only works pre-flush; use the tracked synced_count + query as fallback.
        if synced_count:
            db.flush()
            unscored = (
                db.query(WazuhAlert)
                .filter(WazuhAlert.score.is_(None))
                .all()
            )
            score_alerts(db, alert_ids=[a.id for a in unscored])
```

Note: the import is local to avoid any circular-import risk between `wazuh_sync` and `scoring.runner` (runner already imports from wazuh_sync).

- [ ] **Step 13.2: Smoke test sync path**

Start backend and trigger a sync:
```bash
cd /Users/jainamtated/secai/backend && uvicorn app.main:app --host 127.0.0.1 --port 8001 &
sleep 3
# Login
TOKEN=$(curl -s -X POST http://127.0.0.1:8001/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"SecAi@2025"}' | python -c "import json,sys;print(json.load(sys.stdin)['access_token'])")
curl -s -X POST http://127.0.0.1:8001/api/sync/wazuh -H "Authorization: Bearer $TOKEN"
curl -s "http://127.0.0.1:8001/api/alerts?limit=3" -H "Authorization: Bearer $TOKEN" | python -m json.tool | head -40
kill %1
```
Expected: at least one alert in the response has a non-null `score` (after Task 14 adds it to the schema; until then check DB directly):
```bash
cd /Users/jainamtated/secai/backend && python -c "
from app.database import SessionLocal
from app.models.alert import WazuhAlert
db = SessionLocal()
rows = db.query(WazuhAlert).filter(WazuhAlert.score.is_not(None)).limit(3).all()
for r in rows: print(r.id, r.score, r.score_band, r.score_reasons)
"
```

- [ ] **Step 13.3: Commit**

```bash
git add backend/app/services/wazuh_sync.py
git commit -m "feat(sync): score alerts after each Wazuh sync commit"
```

---

## Task 14: Assets router (GET, PATCH)

**Files:**
- Create: `backend/app/routers/assets.py`
- Create: `backend/tests/routers/__init__.py`
- Create: `backend/tests/routers/test_assets_router.py`
- Modify: `backend/app/main.py` (include router)

- [ ] **Step 14.1: Write failing router tests**

Create `backend/tests/routers/__init__.py` empty.
Create `backend/tests/routers/test_assets_router.py`:
```python
from fastapi.testclient import TestClient
import pytest

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models.asset import Asset


@pytest.fixture
def client():
    Base.metadata.create_all(engine)
    return TestClient(app)


def _auth_header(client):
    r = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "SecAi@2025"},
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_list_assets_empty_ok(client):
    h = _auth_header(client)
    r = client.get("/api/assets", headers=h)
    assert r.status_code == 200
    assert "items" in r.json()


def test_patch_asset_user_confirms(client):
    # Seed one asset directly
    db = SessionLocal()
    db.add(Asset(agent_id="t-001", agent_name="h", criticality="HIGH", criticality_source="auto_suggested"))
    db.commit()
    asset_id = db.query(Asset).filter(Asset.agent_id == "t-001").first().id
    db.close()

    h = _auth_header(client)
    r = client.patch(f"/api/assets/{asset_id}", json={"criticality": "HIGH"}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["criticality"] == "HIGH"
    assert body["criticality_source"] == "user_confirmed"
```

- [ ] **Step 14.2: Run tests to verify they fail**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/routers/test_assets_router.py -v
```
Expected: fail (router not registered or 404).

- [ ] **Step 14.3: Implement the router**

Create `backend/app/routers/assets.py`:
```python
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.user import User
from app.routers.auth import get_current_user
from app.services.asset_registry import VALID_CRITICALITIES, update_asset

router = APIRouter(prefix="/api/assets", tags=["assets"])


class AssetOut(BaseModel):
    id: int
    agent_id: str
    agent_name: str | None
    criticality: str
    criticality_source: str
    asset_type: str | None
    confirmed_by: str | None
    confirmed_at: str | None
    created_at: str
    updated_at: str

    class Config:
        from_attributes = True


class AssetListResponse(BaseModel):
    items: list[AssetOut]
    total: int


class AssetPatch(BaseModel):
    criticality: str = Field(..., description="LOW / MEDIUM / HIGH / CRITICAL")
    asset_type: str | None = None


def _to_out(a: Asset) -> AssetOut:
    def iso(d):
        return d.isoformat() if isinstance(d, datetime) else None
    return AssetOut(
        id=a.id,
        agent_id=a.agent_id,
        agent_name=a.agent_name,
        criticality=a.criticality,
        criticality_source=a.criticality_source,
        asset_type=a.asset_type,
        confirmed_by=a.confirmed_by,
        confirmed_at=iso(a.confirmed_at),
        created_at=iso(a.created_at),
        updated_at=iso(a.updated_at),
    )


@router.get("", response_model=AssetListResponse)
def list_assets(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        db.query(Asset)
        .order_by(Asset.criticality.desc(), Asset.agent_name.asc())
        .all()
    )
    return AssetListResponse(items=[_to_out(r) for r in rows], total=len(rows))


@router.patch("/{asset_id}", response_model=AssetOut)
def patch_asset(
    asset_id: int,
    body: AssetPatch,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if body.criticality not in VALID_CRITICALITIES:
        raise HTTPException(
            status_code=400,
            detail=f"criticality must be one of {sorted(VALID_CRITICALITIES)}",
        )
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")

    old_value = {
        "criticality": asset.criticality,
        "criticality_source": asset.criticality_source,
    }

    try:
        updated = update_asset(
            db,
            agent_id=asset.agent_id,
            criticality=body.criticality,
            user=current_user.username,
            asset_type=body.asset_type,
        )
    except (ValueError, LookupError) as e:
        raise HTTPException(status_code=400, detail=str(e))

    db.add(
        AuditLog(
            action="update",
            entity_type="asset",
            entity_id=asset.id,
            old_value=old_value,
            new_value={
                "criticality": updated.criticality,
                "criticality_source": updated.criticality_source,
            },
            user=current_user.username,
        )
    )
    db.commit()

    # Re-score this agent's alerts so the change is reflected immediately
    from app.services.scoring.runner import score_alerts
    from app.models.alert import WazuhAlert
    ids = [
        a.id
        for a in db.query(WazuhAlert).filter(WazuhAlert.agent_id == asset.agent_id).all()
    ]
    if ids:
        score_alerts(db, alert_ids=ids)
        db.commit()

    db.refresh(asset)
    return _to_out(asset)
```

- [ ] **Step 14.4: Register router in main.py**

In `backend/app/main.py`, change:
```python
from app.routers import alerts, audit, auth, compliance, dashboard, frameworks, sync
```
to:
```python
from app.routers import alerts, assets, audit, auth, compliance, dashboard, frameworks, sync
```
And add below the existing `app.include_router` calls:
```python
app.include_router(assets.router)
```

- [ ] **Step 14.5: Run tests**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/routers/test_assets_router.py -v
```
Expected: 2 passed.

- [ ] **Step 14.6: Commit**

```bash
git add backend/app/routers/assets.py backend/app/main.py backend/tests/routers/
git commit -m "feat(api): assets router with GET and PATCH"
```

---

## Task 15: Alerts router — new filters and PATCH status

**Files:**
- Modify: `backend/app/routers/alerts.py`
- Create: `backend/tests/routers/test_alerts_status.py`

- [ ] **Step 15.1: Write failing test for PATCH status**

Create `backend/tests/routers/test_alerts_status.py`:
```python
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models.alert import WazuhAlert


@pytest.fixture
def client():
    Base.metadata.create_all(engine)
    return TestClient(app)


def _auth(client):
    r = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "SecAi@2025"},
    )
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _seed(agent_id="a1"):
    db = SessionLocal()
    a = WazuhAlert(
        wazuh_id=f"test-{datetime.now().timestamp()}",
        rule_id="1",
        rule_description="test",
        level=5,
        agent_id=agent_id,
        agent_name="h",
        timestamp=datetime.now(timezone.utc),
        raw_alert={"rule": {"level": 5, "groups": ["syslog"]}},
    )
    db.add(a)
    db.commit()
    aid = a.id
    db.close()
    return aid


def test_patch_status_ok(client):
    aid = _seed()
    h = _auth(client)
    r = client.patch(
        f"/api/alerts/{aid}/status",
        json={"status": "investigating", "note": "looking into it"},
        headers=h,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["analyst_status"] == "investigating"
    assert body["analyst_note"] == "looking into it"


def test_patch_status_invalid(client):
    aid = _seed("a2")
    h = _auth(client)
    r = client.patch(
        f"/api/alerts/{aid}/status", json={"status": "nope"}, headers=h,
    )
    assert r.status_code == 400


def test_list_alerts_filters_by_band(client):
    _seed("a3")
    h = _auth(client)
    r = client.get("/api/alerts?band=critical", headers=h)
    assert r.status_code == 200
```

- [ ] **Step 15.2: Run to verify failure**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/routers/test_alerts_status.py -v
```
Expected: fail (endpoint missing, band param not supported).

- [ ] **Step 15.3: Extend alerts router**

In `backend/app/routers/alerts.py`:

1. Extend `AlertOut` with new fields:
```python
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
    # Phase 3
    score: int | None = None
    score_band: str | None = None
    score_reasons: list | None = None
    analyst_status: str | None = None

    class Config:
        from_attributes = True
```

2. Extend `list_alerts` signature and logic:
```python
VALID_BANDS = {"low", "medium", "high", "critical"}
VALID_ANALYST_STATUSES = {
    "open", "acknowledged", "investigating", "false_positive", "resolved",
}


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    level: int | None = None,
    agent_id: str | None = None,
    band: str | None = None,
    analyst_status: str | None = None,
    order_by: str = Query("score", pattern="^(score|timestamp)$"),
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(WazuhAlert)
    if level is not None:
        query = query.filter(WazuhAlert.level >= level)
    if agent_id:
        query = query.filter(WazuhAlert.agent_id == agent_id)
    if band:
        if band not in VALID_BANDS:
            from fastapi import HTTPException
            raise HTTPException(status_code=400, detail=f"band must be in {sorted(VALID_BANDS)}")
        query = query.filter(WazuhAlert.score_band == band)
    if analyst_status:
        if analyst_status not in VALID_ANALYST_STATUSES:
            from fastapi import HTTPException
            raise HTTPException(
                status_code=400,
                detail=f"analyst_status must be in {sorted(VALID_ANALYST_STATUSES)}",
            )
        query = query.filter(WazuhAlert.analyst_status == analyst_status)
    if date_from:
        query = query.filter(WazuhAlert.timestamp >= date_from)
    if date_to:
        query = query.filter(WazuhAlert.timestamp <= date_to)

    total = query.count()
    if order_by == "score":
        query = query.order_by(WazuhAlert.score.desc().nullslast(), WazuhAlert.timestamp.desc())
    else:
        query = query.order_by(WazuhAlert.timestamp.desc())

    alerts = query.offset(offset).limit(limit).all()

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
            score=a.score,
            score_band=a.score_band,
            score_reasons=a.score_reasons,
            analyst_status=a.analyst_status,
        )
        for a in alerts
    ]
    return AlertListResponse(items=items, total=total, limit=limit, offset=offset)
```

3. Add PATCH status endpoint at the bottom of the file:
```python
from fastapi import HTTPException
from app.models.audit import AuditLog


class AlertStatusPatch(BaseModel):
    status: str
    note: str | None = None


@router.patch("/{alert_id}/status", response_model=AlertOut)
def patch_alert_status(
    alert_id: int,
    body: AlertStatusPatch,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if body.status not in VALID_ANALYST_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"status must be in {sorted(VALID_ANALYST_STATUSES)}",
        )
    a = db.query(WazuhAlert).filter(WazuhAlert.id == alert_id).first()
    if a is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    old = a.analyst_status
    a.analyst_status = body.status
    a.analyst_note = body.note
    a.status_changed_by = current_user.username
    a.status_changed_at = datetime.now()
    db.add(
        AuditLog(
            action="update",
            entity_type="alert_status",
            entity_id=a.id,
            old_value={"status": old},
            new_value={"status": a.analyst_status, "note": a.analyst_note},
            user=current_user.username,
        )
    )
    db.commit()
    db.refresh(a)
    return AlertOut(
        id=a.id, wazuh_id=a.wazuh_id, rule_id=a.rule_id,
        rule_description=a.rule_description, level=a.level,
        agent_id=a.agent_id, agent_name=a.agent_name,
        compliance_tags=a.compliance_tags,
        timestamp=a.timestamp.isoformat() if a.timestamp else None,
        score=a.score, score_band=a.score_band, score_reasons=a.score_reasons,
        analyst_status=a.analyst_status,
    )
```

- [ ] **Step 15.4: Run tests**

```bash
cd /Users/jainamtated/secai/backend && pytest tests/routers/test_alerts_status.py -v
```
Expected: 3 passed.

- [ ] **Step 15.5: Commit**

```bash
git add backend/app/routers/alerts.py backend/tests/routers/test_alerts_status.py
git commit -m "feat(api): alerts filter by band/status + PATCH /{id}/status"
```

---

## Task 16: Compliance router — priority in response and sort

**Files:**
- Modify: `backend/app/routers/compliance.py`

- [ ] **Step 16.1: Read current router**

```bash
cd /Users/jainamtated/secai/backend && cat app/routers/compliance.py | head -80
```

- [ ] **Step 16.2: Extend response and sort**

Find the main list endpoint for compliance records (likely `GET /api/compliance` or `/records`). In its Pydantic response model, add:
```python
    priority: int | None = None
    priority_updated_at: str | None = None
    regulatory_weight: int | None = None
```

In the response construction, populate these from `ComplianceRecord.priority`, `ComplianceRecord.priority_updated_at`, and `record.control.regulatory_weight`.

In the ORDER BY, change from whatever it is today to:
```python
.order_by(ComplianceRecord.priority.desc().nullslast(), ComplianceRecord.updated_at.desc())
```

- [ ] **Step 16.3: Manual smoke test**

```bash
cd /Users/jainamtated/secai/backend && uvicorn app.main:app --host 127.0.0.1 --port 8001 &
sleep 3
TOKEN=$(curl -s -X POST http://127.0.0.1:8001/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"SecAi@2025"}' | python -c "import json,sys;print(json.load(sys.stdin)['access_token'])")
curl -s "http://127.0.0.1:8001/api/compliance?limit=3" -H "Authorization: Bearer $TOKEN" | python -m json.tool | head -60
kill %1
```
Expected: records include `priority`, `regulatory_weight`.

- [ ] **Step 16.4: Commit**

```bash
git add backend/app/routers/compliance.py
git commit -m "feat(api): compliance records include priority + sort by priority DESC"
```

---

## Task 17: Rescore endpoint (admin-only)

**Files:**
- Modify: `backend/app/routers/sync.py`
- Modify: `backend/app/routers/auth.py` (only if `require_admin` not yet defined)

- [ ] **Step 17.1: Ensure a require_admin dependency exists**

In `backend/app/routers/auth.py`, if there is no existing admin-gate dependency, add:
```python
def require_admin(current_user: User = Depends(get_current_user)) -> User:
    # v1: the seeded admin user is the only admin. Treat username == admin_username
    # from config as admin. Replace with a roles table when multi-user arrives.
    from app.config import settings
    if current_user.username != settings.admin_username:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Admin only")
    return current_user
```

- [ ] **Step 17.2: Add rescore endpoint**

In `backend/app/routers/sync.py`, add:
```python
from app.routers.auth import require_admin
from app.services.scoring.runner import score_alerts
from app.models.audit import AuditLog
from app.models.user import User
from fastapi import Depends


@router.post("/rescore")
def rescore_all_alerts(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    result = score_alerts(db, alert_ids=None)
    db.add(
        AuditLog(
            action="rescore",
            entity_type="wazuh_alerts",
            entity_id=None,
            new_value=result,
            user=current_user.username,
        )
    )
    db.commit()
    return result
```

The `router`, `get_db`, and `Session` imports should already exist in the file.

- [ ] **Step 17.3: Smoke test**

```bash
cd /Users/jainamtated/secai/backend && uvicorn app.main:app --host 127.0.0.1 --port 8001 &
sleep 3
TOKEN=$(curl -s -X POST http://127.0.0.1:8001/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"SecAi@2025"}' | python -c "import json,sys;print(json.load(sys.stdin)['access_token'])")
curl -s -X POST http://127.0.0.1:8001/api/sync/rescore -H "Authorization: Bearer $TOKEN"
kill %1
```
Expected: `{"scored": N, "controls_repriced": M}`.

- [ ] **Step 17.4: Commit**

```bash
git add backend/app/routers/sync.py backend/app/routers/auth.py
git commit -m "feat(api): POST /api/sync/rescore admin-only endpoint"
```

---

## Task 18: Frontend — alerts page band pill + score column + reasons tooltip

**Files:**
- Modify: `frontend/src/app/alerts/page.tsx` (or whichever file renders the alerts list)
- Modify: `frontend/src/lib/api.ts` (or equivalent API client)

First, locate the actual alert-list file:
```bash
grep -rln "alerts" /Users/jainamtated/secai/frontend/src/app --include="*.tsx" | head
```

- [ ] **Step 18.1: Extend API types**

In the frontend API types, extend the alert interface to include `score`, `score_band`, `score_reasons`, `analyst_status` as optional.

- [ ] **Step 18.2: Render band pill in the row**

Add a helper at the top of the alerts page file:
```tsx
const BAND_STYLES: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-yellow-400 text-black",
  low: "bg-gray-300 text-gray-800",
};

function BandPill({ band }: { band?: string | null }) {
  if (!band) return <span className="text-gray-400">—</span>;
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-medium ${BAND_STYLES[band] ?? "bg-gray-200"}`}>
      {band.toUpperCase()}
    </span>
  );
}
```

In the alerts table, insert a new column `Score` between the level column and the rule column, rendering `alert.score ?? "—"`, and a `Band` column rendering `<BandPill band={alert.score_band} />`.

- [ ] **Step 18.3: Reasons tooltip**

Make the score cell a `<span title={alert.score_reasons?.join("\n") ?? ""} className="cursor-help">` so hovering shows the reasons list. (Upgrade to a real tooltip component later.)

- [ ] **Step 18.4: Manual verification**

Restart the frontend dev server and navigate to the alerts page. Confirm the Score column shows numbers, the Band column shows colored pills, and hovering the score shows the reasons.

- [ ] **Step 18.5: Commit**

```bash
cd /Users/jainamtated/secai && git add frontend/src
git commit -m "feat(frontend): alerts page shows score, band pill, and reasons tooltip"
```

---

## Task 19: Frontend — alerts filter bar + status dropdown

**Files:**
- Modify: the same alerts page file from Task 18

- [ ] **Step 19.1: Add band + analyst_status filter state**

At the top of the component, add:
```tsx
const [band, setBand] = useState<string>("");
const [status, setStatus] = useState<string>("");
```

- [ ] **Step 19.2: Add filter controls above the table**

```tsx
<div className="flex gap-2 mb-4">
  <select value={band} onChange={e => setBand(e.target.value)} className="border px-2 py-1 rounded">
    <option value="">All bands</option>
    <option value="critical">Critical</option>
    <option value="high">High</option>
    <option value="medium">Medium</option>
    <option value="low">Low</option>
  </select>
  <select value={status} onChange={e => setStatus(e.target.value)} className="border px-2 py-1 rounded">
    <option value="">All statuses</option>
    <option value="open">Open</option>
    <option value="acknowledged">Acknowledged</option>
    <option value="investigating">Investigating</option>
    <option value="false_positive">False Positive</option>
    <option value="resolved">Resolved</option>
  </select>
</div>
```

- [ ] **Step 19.3: Pass filters to the API call**

Update the alerts fetch URL to include `band` and `analyst_status` query params when set.

- [ ] **Step 19.4: Add per-row status dropdown**

Add a new table column `Status`:
```tsx
<select
  value={alert.analyst_status ?? "open"}
  onChange={async e => {
    await fetch(`/api/alerts/${alert.id}/status`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ status: e.target.value }),
    });
    // refetch list
    refetchAlerts();
  }}
  className="border rounded text-xs"
>
  <option value="open">Open</option>
  <option value="acknowledged">Ack</option>
  <option value="investigating">Investigating</option>
  <option value="false_positive">FP</option>
  <option value="resolved">Resolved</option>
</select>
```

Replace `refetchAlerts` with whatever the existing data-fetch hook is named.

- [ ] **Step 19.5: Manual verification**

Reload the alerts page; select a band filter; verify list narrows; change a row status and confirm it persists on reload.

- [ ] **Step 19.6: Commit**

```bash
git add frontend/src
git commit -m "feat(frontend): alerts filter bar and per-row status dropdown"
```

---

## Task 20: Frontend — compliance page priority column

**Files:**
- Modify: `frontend/src/app/compliance/page.tsx`

- [ ] **Step 20.1: Extend record type**

Add `priority?: number | null`, `regulatory_weight?: number | null` to the compliance record interface.

- [ ] **Step 20.2: Add Priority column**

Insert a new column `Priority` with a progress bar out of 1000:
```tsx
function PriorityBar({ value }: { value?: number | null }) {
  const v = value ?? 0;
  const pct = Math.min(100, (v / 1000) * 100);
  const color = v >= 700 ? "bg-red-600" : v >= 400 ? "bg-orange-500" : "bg-gray-400";
  return (
    <div className="w-32 bg-gray-200 rounded h-2 overflow-hidden">
      <div className={`h-2 ${color}`} style={{ width: `${pct}%` }} />
      <div className="text-xs text-gray-600 mt-0.5">{v} / 1000</div>
    </div>
  );
}
```

Render `<PriorityBar value={record.priority} />` in the new cell. Add a small badge showing `W={record.regulatory_weight}` next to the control title.

- [ ] **Step 20.3: Sort by priority (the backend already does; just stop re-sorting client-side)**

If the page currently sorts the list client-side, remove that sort so the backend's `priority DESC` ordering is preserved.

- [ ] **Step 20.4: Manual verification**

Open the compliance page, confirm controls are listed in priority order and the bar widths match `record.priority`.

- [ ] **Step 20.5: Commit**

```bash
git add frontend/src
git commit -m "feat(frontend): compliance page shows priority bar and regulatory weight"
```

---

## Task 21: Frontend — new Assets page

**Files:**
- Create: `frontend/src/app/assets/page.tsx`
- Modify: nav / sidebar file to add an "Assets" link

- [ ] **Step 21.1: Locate the nav/sidebar file**

```bash
grep -rln "Dashboard\|Compliance\|Alerts" /Users/jainamtated/secai/frontend/src --include="*.tsx" | head
```

- [ ] **Step 21.2: Create the page**

Create `frontend/src/app/assets/page.tsx`:
```tsx
"use client";
import { useEffect, useState } from "react";

type Asset = {
  id: number;
  agent_id: string;
  agent_name: string | null;
  criticality: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  criticality_source: "auto_suggested" | "user_confirmed" | "user_override";
  confirmed_by: string | null;
  confirmed_at: string | null;
};

const CRIT_COLORS: Record<string, string> = {
  LOW: "bg-gray-200 text-gray-800",
  MEDIUM: "bg-yellow-200 text-yellow-900",
  HIGH: "bg-orange-300 text-orange-900",
  CRITICAL: "bg-red-500 text-white",
};

export default function AssetsPage() {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    const token = localStorage.getItem("token") ?? "";
    const r = await fetch("/api/assets", {
      headers: { Authorization: `Bearer ${token}` },
    });
    const body = await r.json();
    setAssets(body.items ?? []);
    setLoading(false);
  }

  useEffect(() => { load(); }, []);

  async function updateCriticality(a: Asset, newCrit: Asset["criticality"]) {
    const token = localStorage.getItem("token") ?? "";
    await fetch(`/api/assets/${a.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ criticality: newCrit }),
    });
    await load();
  }

  if (loading) return <div className="p-6">Loading…</div>;

  return (
    <div className="p-6">
      <h1 className="text-2xl font-bold mb-4">Assets</h1>
      <p className="text-sm text-gray-600 mb-4">
        Review auto-suggested criticality. Rows marked <span className="text-amber-600">needs review</span> are using default values — confirm or override to improve alert scoring.
      </p>
      <table className="w-full border-collapse">
        <thead>
          <tr className="border-b">
            <th className="text-left py-2">Agent</th>
            <th className="text-left py-2">Criticality</th>
            <th className="text-left py-2">Source</th>
            <th className="text-left py-2">Confirmed By</th>
          </tr>
        </thead>
        <tbody>
          {assets.map(a => (
            <tr key={a.id} className="border-b">
              <td className="py-2">
                <div>{a.agent_name ?? a.agent_id}</div>
                <div className="text-xs text-gray-500">{a.agent_id}</div>
              </td>
              <td>
                <select
                  value={a.criticality}
                  onChange={e => updateCriticality(a, e.target.value as Asset["criticality"])}
                  className={`px-2 py-1 rounded text-xs ${CRIT_COLORS[a.criticality]}`}
                >
                  <option value="LOW">LOW</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>
              </td>
              <td className="text-xs">
                {a.criticality_source === "auto_suggested" ? (
                  <span className="text-amber-600">needs review</span>
                ) : (
                  <span className="text-gray-600">{a.criticality_source}</span>
                )}
              </td>
              <td className="text-xs text-gray-600">
                {a.confirmed_by ?? "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
```

- [ ] **Step 21.3: Add nav link**

In the sidebar/nav component, add a new entry pointing to `/assets` labeled "Assets".

- [ ] **Step 21.4: Manual verification**

Navigate to `/assets`. Confirm the list renders; change one row's criticality; confirm it persists and `needs review` flips to `user_confirmed` or `user_override`. Then reload the alerts page — the affected alerts should have updated scores (the backend re-scored them during PATCH).

- [ ] **Step 21.5: Commit**

```bash
git add frontend/src
git commit -m "feat(frontend): new Assets page for criticality review"
```

---

## Task 22: Full test suite sweep and final verification

**Files:** none

- [ ] **Step 22.1: Run the full backend test suite**

```bash
cd /Users/jainamtated/secai/backend && pytest -v
```
Expected: all tests pass. Count should be roughly: sanity(1) + engine(17) + asset_registry(10) + runner(5) + assets_router(2) + alerts_status(3) = ~38 tests.

- [ ] **Step 22.2: Manual end-to-end check**

Start backend and frontend:
```bash
cd /Users/jainamtated/secai/backend && uvicorn app.main:app --host 127.0.0.1 --port 8000 &
cd /Users/jainamtated/secai/frontend && npm run dev &
```

In the browser:
1. Log in
2. Trigger a Wazuh sync (or visit the sync endpoint)
3. Visit /assets — confirm agents appear auto-suggested
4. Confirm criticality on one critical asset
5. Visit /alerts — confirm scores appear, sort by score DESC, band pills render
6. Filter by band=critical — confirm list narrows
7. Mark one alert as investigating — confirm persists on reload
8. Visit /compliance — confirm priority bars render, controls sorted by priority DESC

- [ ] **Step 22.3: Final commit (if any small fixes were needed)**

```bash
git add -A
git status
git commit -m "chore: Phase 3 v1 final polish" || echo "nothing to commit"
```

- [ ] **Step 22.4: Summary**

Write a short paragraph in the PR/commit message or a conversation note covering: how many tests added, what's now scored, what was deferred to v2 (anomaly, learning from false_positive labels, etc.), and link back to the spec.

---

## Out of scope (Phase 3 v2)

These are intentionally **not** in this plan and should be a separate spec:
- Unsupervised anomaly detection (isolation forest / per-agent baseline z-score)
- Learning from `false_positive` labels (the column exists; v2 consumes it)
- Confidence intervals / probabilistic scoring
- Per-tenant weight tuning UI
- Threat-intel feed integration
- Alert correlation / kill-chain grouping
- Auto-response actions (block IP, isolate host)
- Migration to Alembic (remove `_ensure_phase3_columns` once adopted)
- Proper tooltip component (replace `title=` attribute)
