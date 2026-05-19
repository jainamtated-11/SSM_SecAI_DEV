# Phase 3 v1 — Alert & Control Scoring Engine

**Date:** 2026-04-07
**Status:** Design — awaiting user review
**Product:** SecAi (CSCRF compliance dashboard on Wazuh)
**Scope:** Phase 3 v1 only. The anomaly/ML layer (Phase 3 v2) is intentionally excluded.

---

## 1. Problem

Today, `services/wazuh_sync.py` decides "critical / partial / pass" using a static threshold on Wazuh's `rule.level` (≥12 fail, ≥7 partial, else pass). That signal is too coarse for both user views:

- **SOC view** — every medium-level sshd failure on every machine looks the same, so analysts cannot triage.
- **Compliance view** — controls are ordered by insertion order, so the auditor cannot tell which failing control matters most.

Phase 3 v1 replaces this with a deterministic, explainable scoring engine that serves both views from the same math.

## 2. Goals

- **G1** — Each Wazuh alert gets an integer `score` in `[0, 100]` and a `band` (`critical/high/medium/low`), with a human-readable list of reasons.
- **G2** — Each CSCRF control gets an integer `priority` in `[0, 1000]` derived from the same scoring signal × a regulatory weight.
- **G3** — Zero ML in v1. The whole engine is pure functions over stored data, fully unit-testable, auditor-explainable.
- **G4** — The engine is a single shared entry point (`score_alerts`) reusable by sync, re-score endpoints, and the future v2 anomaly layer.
- **G5** — SOC workflow: analysts can mark an alert `acknowledged / investigating / false_positive / resolved` without mutating the score.

## 3. Non-Goals (v1)

- No ML, no baselining, no anomaly detection — that is Phase 3 v2, separate spec.
- No learning from `false_positive` labels (the column is collected, but unused by the engine).
- No external threat-intel feeds. MITRE data comes only from what Wazuh already tags.
- No per-tenant weight tuning UI. Weights live in `app/config.py`.
- No Alembic / migration framework. v1 uses the existing `Base.metadata.create_all()` startup path plus a one-time ALTER script for existing DBs.

## 4. Key Design Decisions (from brainstorm)

| # | Decision | Chosen |
|---|---|---|
| D1 | Scope | Alerts (SOC view) **and** controls (compliance view), shared engine |
| D2 | Score philosophy | Weighted blend: rule level + asset impact + MITRE threat match |
| D3 | Build order | Deterministic v1 first (this spec); anomaly layer is a separate v2 spec |
| D4 | Asset criticality source | Auto-suggest on first sight + manual confirm/override, with audit trail |
| D5 | Control priority rollup | `regulatory_weight × worst_recent_alert_score`, 24h window |
| D6 | Engine placement | Separate scoring pass called after `sync_wazuh_alerts` commits; same function reusable for re-score |
| D7 | Analyst workflow | Status column only (`acknowledged/investigating/false_positive/resolved`); scores are read-only |

## 5. Architecture

```
Wazuh Indexer
   │  (fetch_alerts_from_indexer — unchanged)
   ▼
sync_wazuh_alerts           writes raw WazuhAlert, updates ComplianceRecord status
   │  (commit)
   ▼
score_alerts(new_ids)       NEW. reads alert+asset+control, writes
   │                        score/band/reasons, recomputes ComplianceRecord.priority
   ▼
SOC view (alerts)           Compliance view (controls)
ORDER BY score DESC         ORDER BY priority DESC
filter band=critical        filter status=fail
filter analyst_status=open
```

All new code lives under `backend/app/services/scoring/` and `backend/app/routers/assets.py`. Existing files get additive changes only.

### 5.1 Module layout

```
backend/app/
├── services/
│   ├── scoring/                  NEW
│   │   ├── __init__.py
│   │   ├── engine.py             pure scoring functions (no I/O)
│   │   ├── mitre_tactics.py      high-severity tactic list
│   │   └── runner.py             DB orchestration: score_alerts(db, ids=None)
│   └── asset_registry.py         NEW. auto-suggest + CRUD for Asset
├── routers/
│   └── assets.py                 NEW. GET/PATCH assets
├── models/
│   └── asset.py                  NEW. Asset model
└── seed/
    └── cscrf_controls.py         EXTENDED. seeds regulatory_weight per control
```

### 5.2 Component responsibilities

| Component | Depends on | Does |
|---|---|---|
| `scoring/engine.py` | nothing (pure) | Given `(alert_dict, asset_obj, config)` returns `ScoreResult(score, band, reasons)`. No DB, no HTTP. |
| `scoring/mitre_tactics.py` | nothing | Constant set of high-severity MITRE tactics. |
| `scoring/runner.py` | `engine`, `asset_registry`, DB | `score_alerts(db, alert_ids=None)` — loads alerts, asset, runs engine, writes back. Also recomputes affected `ComplianceRecord.priority`. |
| `asset_registry.py` | DB | `ensure_asset(db, agent_id, agent_name, groups)` — upsert with auto-suggested criticality. `update_asset(db, asset_id, criticality, user)` — manual confirm/override with audit. |
| `routers/assets.py` | `asset_registry` | Thin HTTP layer, auth-gated. |

### 5.3 Testability

- `engine.py` is pure — every formula branch gets a unit test with fixture alert dicts.
- `runner.py` gets integration tests against an in-memory SQLite DB, seeded with 3 agents of different criticalities and 5 alerts of varying levels/MITRE tags.
- `asset_registry.py` auto-suggest rules get a table-driven test (input agent groups → expected criticality).

## 6. Data Model

### 6.1 New table: `assets` (`models/asset.py`)

| column | type | notes |
|---|---|---|
| `id` | int PK | |
| `agent_id` | str(50), unique, not null | matches `WazuhAlert.agent_id` |
| `agent_name` | str(255) | cached from Wazuh |
| `criticality` | enum `LOW/MEDIUM/HIGH/CRITICAL` | default `MEDIUM` |
| `criticality_source` | enum `auto_suggested/user_confirmed/user_override` | auditor trail |
| `asset_type` | str(100), nullable | free text v1 (`server`, `db`, `trading-app`, etc.) |
| `confirmed_by` | str(100), nullable | username from auth |
| `confirmed_at` | datetime, nullable | |
| `created_at` | datetime, not null | |
| `updated_at` | datetime, not null | |

Index: `ix_assets_agent_id` (unique).

### 6.2 Extend `wazuh_alerts`

New columns on `WazuhAlert`:

| column | type | notes |
|---|---|---|
| `score` | int, nullable | null = not yet scored |
| `score_band` | str(10), nullable | `low/medium/high/critical` — stored for indexed filter |
| `score_reasons` | JSON, nullable | list of short strings |
| `analyst_status` | str(20), not null | default `open` |
| `analyst_note` | text, nullable | optional free text when status changes |
| `status_changed_by` | str(100), nullable | |
| `status_changed_at` | datetime, nullable | |
| `scored_at` | datetime, nullable | |

Composite index: `ix_alerts_band_status_time` on `(score_band, analyst_status, timestamp DESC)` — covers the SOC "critical + open, newest first" query.

### 6.3 Extend `controls`

| column | type | notes |
|---|---|---|
| `regulatory_weight` | int, not null, default 5 | 1–10; seeded per CSCRF circular |

### 6.4 Extend `compliance_records`

| column | type | notes |
|---|---|---|
| `priority` | int, nullable | `regulatory_weight × worst_recent_alert_score`, recomputed by runner |
| `priority_updated_at` | datetime, nullable | |

Index: `ix_compliance_priority` on `priority DESC`.

### 6.5 Migration strategy (v1)

No Alembic. The startup path already calls `Base.metadata.create_all()`, which handles new tables. Existing SQLite DBs will **not** auto-add columns, so `app/main.py` startup gains a small idempotent `_ensure_phase3_columns(engine)` helper that runs `ALTER TABLE IF NOT EXISTS`-style checks against `PRAGMA table_info` and adds missing columns. Removed cleanly when prod moves to PostgreSQL + Alembic.

## 7. Scoring Formula

### 7.1 Alert score (0–100)

```
alert_score = rule_level_component + asset_component + threat_component
```

**Rule-level component (0–30)**
```
rule_level_component = min(alert.rule.level, 15) * 2
```

**Asset component (0–30)**

| criticality | points |
|---|---|
| LOW | 0 |
| MEDIUM | 10 |
| HIGH | 20 |
| CRITICAL | 30 |

If no `Asset` row exists for `agent_id`, `asset_registry.ensure_asset` creates one with auto-suggested criticality (default MEDIUM). A reason string records "asset not yet confirmed" so SOC knows the score will firm up after confirmation.

**Threat component (0–40)** — from `alert.rule.mitre`:

| state | points |
|---|---|
| no `mitre` tag | 0 |
| mitre tag present, tactic not high-severity | 15 |
| tactic in high-severity set | 40 |

High-severity MITRE tactics (hardcoded in `scoring/mitre_tactics.py`):
```
Initial Access, Credential Access, Privilege Escalation,
Lateral Movement, Impact, Exfiltration
```

**Bands** (thresholds in `app/config.py`):

| band | score |
|---|---|
| `critical` | 80–100 |
| `high` | 60–79 |
| `medium` | 30–59 |
| `low` | 0–29 |

### 7.2 Control priority (0–1000)

```
priority = control.regulatory_weight × worst_recent_alert_score
```

- `regulatory_weight` ∈ [1, 10]
- `worst_recent_alert_score` is computed per control by the runner as follows: iterate `WazuhAlert` rows with `timestamp >= now - 24h`, for each alert derive its matched control IDs using the existing `RULE_GROUP_TO_CONTROLS` mapping, and for each control take `max(alert.score)` across its matching alerts. `ComplianceRecord` is not joined directly because it only stores the latest `evidence_ref`, not a history.
- The 24h window is a constant in `app/config.py` (`PRIORITY_WINDOW_HOURS`).
- If no alerts in the window: fall back to score of most recent alert ever mapped to this control.
- If no alerts at all (manual evidence only): `priority = regulatory_weight × 50`.

### 7.3 Worked example

`sshd` failed-login alert, Wazuh level 10, MITRE T1110 (Brute Force, Credential Access), on a production trading server tagged CRITICAL:

```
rule_level_component  = 10 * 2        = 20
asset_component       (CRITICAL)      = 30
threat_component      (Credential Access, high-sev) = 40
------------------------------------------------------
alert_score                            = 90   → band "critical"
```

Linked control `CSCRF-PR-002 MFA`, `regulatory_weight = 9`:
```
priority = 9 × 90 = 810 / 1000
```

Same alert on a dev workstation (LOW, no MITRE): `20 + 0 + 0 = 20` → band `low`. This difference is the point of the engine.

### 7.4 Regulatory weight seed

Added to `app/seed/cscrf_controls.py`. Example starter values (ops can tune):

| control | weight |
|---|---|
| `CSCRF-PR-002` MFA | 9 |
| `CSCRF-PR-007` Encryption at Rest | 9 |
| `CSCRF-PR-008` Encryption in Transit | 9 |
| `CSCRF-PR-004` Privileged Access Mgmt | 9 |
| `CSCRF-ID-002` Vulnerability Assessment | 8 |
| `CSCRF-PR-012` File Integrity Monitoring | 8 |
| `CSCRF-DT-004` IDS | 8 |
| `CSCRF-PR-010` Patch Management | 7 |
| `CSCRF-AU-005` Audit Trail Integrity | 7 |
| `CSCRF-DT-002` SIEM Implementation | 6 |
| `CSCRF-DT-003` Log Management | 6 |
| all others | 5 (default) |

The existing seed uses an "ensured" update pattern — weights upsert without clobbering customer data.

## 8. API Changes

All routes stay under existing auth (JWT from `routers/auth.py`).

### 8.1 New router: `routers/assets.py`

| method | path | purpose |
|---|---|---|
| `GET /assets` | | list all assets with criticality, sort `criticality DESC, agent_name ASC` |
| `GET /assets/{id}` | | single asset detail incl. audit of confirm/override |
| `PATCH /assets/{id}` | body `{criticality, asset_type?}` | confirm or override; writes `criticality_source = user_confirmed` or `user_override`, `confirmed_by`, `confirmed_at`; emits `AuditLog` row; triggers re-score of that asset's alerts |

### 8.2 Extended: `routers/alerts.py`

New query parameters on `GET /alerts`:
- `band=critical|high|medium|low`
- `analyst_status=open|acknowledged|investigating|false_positive|resolved`
- `order_by=score|timestamp` (default `score`)
- `limit`, `offset` unchanged

New route:
- `PATCH /alerts/{id}/status` — body `{status, note?}`. Writes `analyst_status`, `status_changed_by/at`, optional `analyst_note`, emits `AuditLog` row. Does NOT re-score.

### 8.3 Extended: `routers/compliance.py`

Response for `GET /compliance` gains `priority` and `priority_updated_at` fields on each record. Default sort becomes `priority DESC, updated_at DESC`.

### 8.4 Extended: `routers/sync.py`

New route:
- `POST /sync/rescore` — no body. Calls `scoring.runner.score_alerts(db, alert_ids=None)`. Used after weight changes or bulk asset confirmations. Audit-logged.

## 9. Dashboard / Frontend Surfacing

In-scope UI changes (minimal — the backend is where Phase 3 lives):

1. **Alerts page** — add a colored band pill (red/orange/yellow/gray), a `score` column, and a hoverable tooltip that lists `score_reasons`. Add status dropdown and filter bar for `band` and `analyst_status`.
2. **Compliance page** — sort default by `priority DESC`; add a `priority` column rendered as a progress bar out of 1000; show `regulatory_weight` as a small badge.
3. **New Assets page** — table of agents, criticality dropdown, "confirmed" checkmark, bulk-confirm action. When an auto-suggested asset has not been confirmed, it shows an amber "needs review" badge to match the alert reason string.

Dashboard-page layout changes are kept minimal — Phase 3 reuses existing Next.js pages and card components. No new routes, no shared-state changes.

## 10. Testing Strategy

- **Unit tests (`tests/scoring/test_engine.py`)** — every branch of every component has at least one test, plus boundary tests for band thresholds (79→80 transition, 29→30 transition, etc.).
- **Unit tests (`tests/scoring/test_asset_registry.py`)** — auto-suggest rules are table-driven: list of `(groups, hostname) → expected criticality`, ~15 cases.
- **Integration tests (`tests/scoring/test_runner.py`)** — in-memory SQLite, seed 3 agents + 5 alerts + 3 controls, call `score_alerts`, assert DB state (scores, bands, priorities).
- **Router tests (`tests/routers/test_assets.py`, `test_alerts_status.py`)** — FastAPI TestClient, confirm auth gate, confirm audit log writes.
- **Regression** — existing `wazuh_sync` tests must still pass unchanged.

Target: 80%+ coverage on `services/scoring/` (the pure-function core); 60%+ on runner/registry glue.

## 11. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Existing SQLite DBs won't auto-gain new columns → startup crash | `_ensure_phase3_columns` idempotent ALTER at startup |
| Scoring run turns into a slow loop when alert volume grows | `score_alerts` batches by `alert_ids`, only scores unscored rows by default; full rescore is an explicit endpoint |
| Weight seeds get clobbered on redeploy | Seed uses existing "ensured" upsert pattern — verified in `test_seed_weight_upsert` |
| MITRE tactic list goes stale vs. current Wazuh rulesets | Constant list in one file; doc comment points ops at Wazuh release notes to review annually |
| Regulatory weights drift from actual SEBI CSCRF text | Weights are doc-commented per control with circular reference; any change is a code review |
| No Alembic in v1 → hard to change schema later | Called out as explicit tech debt; first thing to add when moving to Postgres |

## 12. Out of scope — explicitly deferred to Phase 3 v2

- Unsupervised anomaly detection (isolation forest / per-agent baseline z-score)
- Learning from `false_positive` labels
- Confidence intervals / probabilistic scoring
- Per-tenant weight tuning UI
- Threat-intel feed integration
- Alert correlation / kill-chain grouping
- Auto-response actions (block IP, isolate host)

v2 will be a separate spec that plugs into the `scoring.runner` entry point — adding an `anomaly_component` to the engine's output without disturbing the deterministic v1 math.

## 13. Open questions for user review

1. Are the starter `regulatory_weight` seed values in §7.4 right, or should the product team own that list before implementation?
2. Is 24h the right "recent alerts" window for control priority, or should it be 7 days to smooth one-off blips?
3. Band thresholds (80/60/30) — fine for v1 or need tuning after seeing real data?
4. Should `POST /sync/rescore` be auth-gated to admin-role-only, or any authenticated user?
