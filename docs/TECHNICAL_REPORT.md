# SecAi — Technical Report

**Product:** SecAi - Compliance as a Service Dashboard
**Framework:** SEBI CSCRF (Cyber Security and Cyber Resilience Framework)
**Date:** 22 April 2026
**Version:** 1.0.0

---

## 1. Executive Summary

SecAi is a compliance monitoring dashboard built to automate SEBI CSCRF compliance tracking for regulated entities in the Indian securities market. It integrates with Wazuh (open-source SIEM/XDR) to automatically assess security controls and generate real-time compliance posture reports.

**Current State:**
- 75 CSCRF controls mapped across 5 NIST functions (Identify, Protect, Detect, Respond, Recover)
- 32 controls automated via Wazuh integration (42.7% automation)
- 43 controls require manual attestation (governance, policy, procedural controls)
- All 32 automated controls are functional and returning live compliance data
- Overall compliance score: ~33% (17 pass, 15 partial, 43 not assessed)

---

## 2. Architecture

### 2.1 System Overview

```
+------------------+       +------------------+       +------------------+
|                  |       |                  |       |                  |
|  Next.js 14      | <---> |  FastAPI         | <---> |  Wazuh 4.11.2    |
|  Frontend        |  API  |  Backend         |       |  (VM)            |
|  (localhost:3000)|       |  (localhost:8000)|       |  (192.168.56.2)  |
|                  |       |                  |       |                  |
+------------------+       +--------+---------+       +--------+---------+
                                    |                          |
                                    v                          v
                           +--------+---------+       +--------+---------+
                           |                  |       |                  |
                           |  SQLite          |       |  OpenSearch      |
                           |  (secai.db)      |       |  (Wazuh Indexer) |
                           |                  |       |  Port 9200       |
                           +------------------+       +------------------+
```

### 2.2 Technology Stack

| Layer       | Technology         | Version   | Purpose                              |
|-------------|--------------------|-----------|--------------------------------------|
| Frontend    | Next.js            | 14.2.35   | Dashboard UI, SSR/CSR hybrid         |
| Frontend    | Tailwind CSS       | 3.x       | Styling framework                    |
| Frontend    | Recharts           | —         | Compliance score visualisations      |
| Frontend    | Lucide React       | —         | Icon library                         |
| Backend     | FastAPI            | 0.115.0   | REST API server                      |
| Backend     | SQLAlchemy         | 2.0.35    | ORM and database access              |
| Backend     | Alembic            | 1.14.1    | Database migrations                  |
| Backend     | httpx              | 0.27.0    | Async HTTP client for Wazuh APIs     |
| Backend     | python-jose        | 3.3.0     | JWT authentication                   |
| Backend     | Pydantic Settings  | 2.5.0     | Configuration management             |
| Database    | SQLite             | —         | MVP data store (→ PostgreSQL prod)   |
| SIEM        | Wazuh              | 4.11.2    | Security monitoring and alerting     |
| SIEM        | OpenSearch         | —         | Wazuh Indexer (alert storage)        |
| Infra       | VirtualBox         | —         | Wazuh host (Ubuntu 22.04, 6CPU/7GB) |

### 2.3 Monitored Agents

| Agent ID | Name                       | OS              | IP            | Status |
|----------|----------------------------|-----------------|---------------|--------|
| 000      | jainam-virtualbox          | Ubuntu 22.04.5  | 127.0.0.1     | Active |
| 001      | jainams-MacBook-Pro.local  | macOS 15.7.1    | 192.168.56.1  | Active |

---

## 3. Backend Architecture

### 3.1 Project Structure

```
backend/
├── alembic/                    # Database migration scripts
│   └── versions/
│       ├── f7af69e773e0_initial_schema.py
│       └── 9090872292b0_add_category_circular_ref_section_ref_.py
├── app/
│   ├── main.py                 # FastAPI app, lifespan, CORS, router registration
│   ├── config.py               # Pydantic Settings (env-based configuration)
│   ├── database.py             # SQLAlchemy engine, session factory
│   ├── models/
│   │   ├── framework.py        # Framework, Control models
│   │   ├── compliance.py       # ComplianceRecord model
│   │   ├── alert.py            # WazuhAlert model
│   │   ├── audit.py            # AuditLog model
│   │   └── user.py             # User model
│   ├── routers/
│   │   ├── auth.py             # JWT login, user management, OAuth2 bearer
│   │   ├── dashboard.py        # Aggregated dashboard endpoint
│   │   ├── frameworks.py       # Framework CRUD, control listing with status
│   │   ├── compliance.py       # Compliance record CRUD (manual + automated)
│   │   ├── alerts.py           # Alert listing, filtering, statistics
│   │   ├── audit.py            # Audit log viewer
│   │   └── sync.py             # Wazuh sync trigger, rebuild, status
│   ├── seed/
│   │   └── cscrf_controls.py   # 75 SEBI CSCRF controls (NIST-aligned taxonomy)
│   └── services/
│       ├── wazuh_sync.py       # Wazuh integration (scroll API, API assessment)
│       └── score_calculator.py # Compliance scoring engine
├── requirements.txt
└── tests/
    ├── conftest.py
    └── test_sanity.py
```

### 3.2 Database Schema

**5 tables** managed via Alembic migrations:

```
frameworks
├── id (PK)
├── name                    # "SEBI CSCRF"
├── version                 # "2024-v2"
└── description

controls
├── id (PK)
├── framework_id (FK → frameworks)
├── control_id              # "PR.AC-01" (NIST-aligned)
├── domain                  # "Identify" | "Protect" | "Detect" | "Respond" | "Recover"
├── category                # "PR.AC" | "ID.AM" | etc.
├── title
├── description
├── severity                # "high" | "medium"
├── automated               # true/false
├── wazuh_rule_groups       # JSON array: ["syscheck", "config_changed"]
├── applicability           # JSON array: ["MII", "Qualified RE", ...]
├── circular_ref            # SEBI circular reference
└── section_ref             # e.g. "D.2.1.2.a"

compliance_records
├── id (PK)
├── control_id (FK → controls)
├── status                  # "pass" | "fail" | "partial" | "not_assessed"
├── evidence_type           # "wazuh_alert" | "wazuh_api" | "manual" | "document"
├── evidence_ref            # Wazuh alert ID or document reference
├── notes
├── assessed_at
├── assessed_by
├── created_at
└── updated_at

wazuh_alerts
├── id (PK)
├── wazuh_id (UNIQUE)       # OpenSearch document _id
├── rule_id
├── rule_description
├── level                   # Wazuh alert severity (0-15)
├── agent_id
├── agent_name
├── compliance_tags         # JSON: {pci_dss, hipaa, nist_800_53, ...}
├── timestamp
└── raw_alert               # Full JSON alert for forensics

audit_logs
├── id (PK)
├── action                  # "create" | "update" | "delete" | "sync"
├── entity_type
├── entity_id
├── old_value (JSON)
├── new_value (JSON)
├── user
├── ip_address
└── created_at

users
├── id (PK)
├── username (UNIQUE)
├── hashed_password
├── role                    # "admin" | "viewer"
└── is_active
```

### 3.3 API Endpoints

| Method | Endpoint                  | Auth | Description                                        |
|--------|---------------------------|------|----------------------------------------------------|
| POST   | `/api/auth/login`         | No   | OAuth2 password login, returns JWT                 |
| GET    | `/api/dashboard`          | Yes  | Aggregated scores, alerts, violations              |
| GET    | `/api/frameworks`         | Yes  | List frameworks with scores                        |
| GET    | `/api/frameworks/{id}`    | Yes  | Framework detail with all controls and statuses    |
| GET    | `/api/compliance`         | Yes  | List compliance records (filterable)               |
| POST   | `/api/compliance`         | Yes  | Create manual compliance record                    |
| PUT    | `/api/compliance/{id}`    | Yes  | Update compliance record                           |
| DELETE | `/api/compliance/{id}`    | Yes  | Delete compliance record                           |
| GET    | `/api/alerts`             | Yes  | List cached alerts (filterable, paginated)         |
| GET    | `/api/alerts/stats`       | Yes  | Alert statistics (by level, agent, rule)           |
| GET    | `/api/audit`              | Yes  | Audit log viewer                                   |
| POST   | `/api/sync/trigger`       | Yes  | Trigger Wazuh sync (alerts + API controls)         |
| POST   | `/api/sync/rebuild`       | Yes  | Rebuild compliance from cached alerts              |
| GET    | `/api/sync/status`        | Yes  | Sync status (last sync, count, errors)             |
| GET    | `/api/health`             | No   | Health check                                       |

### 3.4 Scoring Engine

Compliance score formula:

```
score = (passing + 0.5 × partial) / total × 100
```

Scores are calculated at three levels:
- **Overall**: Across all frameworks
- **Framework-level**: Per framework (SEBI CSCRF)
- **Domain-level**: Per NIST function (Identify, Protect, Detect, Respond, Recover)

Alert severity → compliance status mapping:

| Wazuh Alert Level | Compliance Status | Meaning                           |
|-------------------|-------------------|-----------------------------------|
| 0–6               | Pass              | Informational / low severity      |
| 7–11              | Partial           | Medium severity, needs attention  |
| 12+               | Fail              | Critical, compliance violation    |

---

## 4. Wazuh Integration (wazuh_sync.py)

### 4.1 Data Sources

The sync engine pulls data from two Wazuh sources:

**Source 1: Wazuh Indexer (OpenSearch) — Alert-based assessment**
- Endpoint: `https://192.168.56.2:9200/wazuh-alerts-*/_search`
- Uses the **OpenSearch Scroll API** for complete pagination
- Batch size: 1,000 alerts per scroll page, up to 20 pages (20k alerts max)
- Scroll keepalive: 2 minutes
- Deduplication: Pre-loads existing `wazuh_id` set into memory for O(1) lookups
- Commits: Batched every 200 alerts to avoid large transactions

**Source 2: Wazuh Manager API — Non-alert assessment**
- Endpoint: `https://192.168.56.2:55000`
- Authenticates via JWT (`/security/user/authenticate`)
- Assesses controls that rely on inventory data or module status:
  - `/syscollector/{agent}/hardware` — Asset inventory
  - `/syscollector/{agent}/packages` — Software inventory
  - `/syscollector/{agent}/ports` — Network port data (firewall assessment)
  - Indexer queries for `ids`, `suricata`, `web`, `attack` rule group presence

### 4.2 Rule Group → Control Mapping

22 Wazuh rule groups are mapped to 32 CSCRF controls:

| Rule Group              | Alert Count | Controls Mapped To                                    |
|-------------------------|-------------|-------------------------------------------------------|
| syscheck                | 3,780       | PR.DS-03, PR.IP-08, RS.AN-01, DA.CM-02               |
| syscheck_file           | 3,780       | PR.DS-03, PR.IP-08                                    |
| syscheck_entry_modified | 3,778       | PR.DS-03, PR.IP-08                                    |
| syslog                  | 1,059       | ID.RARM-03, PR.AC-04, PR.AC-08, RS.AN-01, DA.CM-01/02|
| sca                     | 617         | PR.AC-05, PR.AC-12, PR.DS-01, PR.IP-03/07, PR.MA-01  |
| pam                     | 531         | PR.AC-01                                              |
| authentication_success  | 476         | PR.AC-01/02/03, PR.PT-03                              |
| dpkg                    | 266         | ID.AM-05, PR.MA-02, PR.IP-08                          |
| config_changed          | 185         | PR.IP-08                                              |
| sudo                    | 140         | PR.AC-01, PR.AC-04                                    |
| vulnerability-detector  | 129         | ID.AM-02/05, ID.RARM-01/03, PR.MA-02, DA.CM-03       |
| sshd                    | 109         | PR.AC-01/02, PR.AC-05                                 |
| adduser                 | 11          | PR.AC-01                                              |
| systemd                 | 7           | PR.AC-08, DA.CM-01                                    |
| authentication_failed   | 5           | PR.AC-01/02, PR.AC-05, PR.PT-03                       |
| invalid_login           | 4           | PR.AC-01, PR.AC-05                                    |
| apparmor                | 1           | PR.AC-01, PR.PT-01                                    |
| rootcheck               | 1           | PR.AC-11, PR.MA-01, PR.PT-01                          |

**API-assessed controls** (no alerts, assessed via Wazuh Manager API):

| Control   | Title                         | Data Source     | Status Logic                        |
|-----------|-------------------------------|-----------------|-------------------------------------|
| ID.AM-01  | Asset Inventory               | syscollector    | Pass if hardware/packages found     |
| DA.CM-04  | Capacity Monitoring           | syscollector    | Pass if hardware data available     |
| PR.AC-09  | Network Segmentation          | ports + indexer | Pass if firewall data present       |
| PR.AC-10  | WAF / IDS / Proxy Deployment  | indexer query   | Pass if IDS alerts exist            |
| DA.CM-05  | Intrusion Detection System    | indexer query   | Pass if IDS/Suricata alerts exist   |
| PR.AC-07  | API Authentication            | indexer query   | Pass if web/attack alerts exist     |
| PR.PT-02  | API Security (OWASP Top 10)   | indexer query   | Pass if web/attack alerts exist     |

### 4.3 Sync Reliability Improvements

**Problem:** Original sync used a single bounded query (`size=500`) that missed alerts when > 500 existed.

**Before:**
```
fetch_alerts_from_indexer(limit=500)  # Capped at 500 results
→ 2,857 of 6,831 alerts cached (41.8% miss rate)
```

**After:**
```
_scroll_all_alerts()  # OpenSearch Scroll API, paginated
→ 6,831 of 6,831 alerts cached (0% miss rate)
```

Key improvements:
1. **Scroll API pagination** — Fetches all alerts regardless of count
2. **Batch commits** — Every 200 alerts, prevents large transaction failures
3. **In-memory dedup** — Pre-loads existing IDs into a `set` for O(1) lookups instead of per-alert DB queries
4. **API-based assessment** — Controls dependent on non-alert data (syscollector, module status) are now assessed every sync
5. **Scroll cleanup** — Always releases the scroll context in a `finally` block

---

## 5. SEBI CSCRF Control Coverage

### 5.1 Coverage Summary

| NIST Function | Total | Automated | Manual | Auto % |
|---------------|-------|-----------|--------|--------|
| Identify      | 18    | 5         | 13     | 27.8%  |
| Protect       | 33    | 21        | 12     | 63.6%  |
| Detect        | 9     | 6         | 3      | 66.7%  |
| Respond       | 10    | 1         | 9      | 10.0%  |
| Recover       | 5     | 0         | 5      | 0.0%   |
| **Total**     | **75**| **32**    | **43** | **42.7%** |

### 5.2 Current Compliance Scores (as of 20 April 2026)

| Domain   | Score  | Pass | Partial | Fail | Not Assessed |
|----------|--------|------|---------|------|--------------|
| Identify | 22.2%  | 3    | 2       | 0    | 13           |
| Protect  | 47.0%  | 10   | 11      | 0    | 12           |
| Detect   | 44.4%  | 3    | 2       | 0    | 4            |
| Respond  | 10.0%  | 1    | 0       | 0    | 9            |
| Recover  | 0.0%   | 0    | 0       | 0    | 5            |

### 5.3 Control Taxonomy

Controls use the official SEBI CSCRF NIST-aligned taxonomy:

```
Function.Category-Sequence
  │         │         │
  │         │         └─ Sequential number (01, 02, ...)
  │         └─────────── Category code (AM, GV, AC, DS, ...)
  └───────────────────── Function prefix (ID, PR, DA, RS, RC)
```

18 categories across 5 functions:

| Function | Categories                                              |
|----------|---------------------------------------------------------|
| Identify | ID.AM, ID.GV, ID.RARM, ID.SC                           |
| Protect  | PR.AC, PR.AT, PR.DS, PR.IP, PR.MA, PR.PT               |
| Detect   | DA.CM, DA.DP                                            |
| Respond  | RS.RP, RS.CO, RS.AN, RS.IM                              |
| Recover  | RC.PL, RC.CO                                            |

### 5.4 Manual Controls (43) — Requiring Attestation

These controls are inherently non-automatable through Wazuh:

| Category | Controls | Examples |
|----------|----------|----------|
| Governance & Policy (ID.GV) | 6 | Cybersecurity policy, CISO designation, Tech Committee, Policy review |
| Risk & Supply Chain (ID.RARM, ID.SC) | 4 | Scenario testing, CTI, SBOM, Concentration risk |
| Training (PR.AT) | 2 | Staff awareness, Senior mgmt training |
| Physical/Procedural | 3 | Physical access, BYOD, Data disposal |
| Audit & Certification (PR.IP) | 2 | CERT-In audit, ISO 27001 |
| Development (PR.IP) | 3 | SSDLC, Anti-phishing, Gen AI SOPs |
| Incident Response (RS.RP, RS.CO, RS.AN, RS.IM) | 10 | CCMP, SEBI 6hr reporting, CERT-In reporting, RCA |
| Detection (DA.CM, DA.DP) | 4 | SOC efficacy, Red teaming, BAS/Decoy, C-SOC |
| Recovery (RC.PL, RC.CO) | 5 | DR drills, RTO/RPO, Stakeholder comms, Breach disclosure |
| Other (ID.AM) | 4 | Critical systems approval, Third-party standards, Network docs |

---

## 6. Frontend Architecture

### 6.1 Pages

| Route                  | Component              | Purpose                                    |
|------------------------|------------------------|--------------------------------------------|
| `/login`               | LoginPage              | OAuth2 password authentication             |
| `/`                    | DashboardPage          | Overall scores, charts, violations, alerts |
| `/frameworks`          | FrameworksPage         | Framework list with compliance scores      |
| `/frameworks/[id]`     | FrameworkDetailPage    | Domain accordion view with all 75 controls |
| `/compliance`          | CompliancePage         | Compliance record management               |
| `/alerts`              | AlertsPage             | Wazuh alert viewer with filters            |
| `/audit`               | AuditPage              | Audit trail of all changes                 |

### 6.2 Components

| Component    | Purpose                                              |
|--------------|------------------------------------------------------|
| Sidebar      | Navigation, Sync Now button, last sync timestamp     |
| ScoreCard    | Circular progress indicator with percentage           |
| StatusBadge  | Color-coded badge (pass=green, partial=yellow, fail=red) |

### 6.3 Branding

- Product name: **SecAi** ("Sec" in white, "Ai" in blue #0080FF)
- Dark theme with navy/black background (bg-gray-950)
- Fingerprint logo
- Accent colours: blue (#3B82F6) for primary, red for violations, yellow for warnings

---

## 7. Security

### 7.1 Authentication

- JWT-based authentication (HS256)
- OAuth2 password bearer token flow
- Token expiry: 60 minutes (configurable)
- Password hashing: bcrypt via passlib
- Admin user auto-created on startup

### 7.2 Wazuh Connection

- TLS with certificate verification disabled (`verify=False`) — acceptable for internal VM
- Wazuh API auth: username/password → JWT token
- Wazuh Indexer auth: HTTP Basic Auth
- Credentials stored in `.env` file (not committed to git)

### 7.3 CORS

Restricted to localhost development origins:
- `http://localhost:3000`
- `http://127.0.0.1:3000`

### 7.4 Audit Trail

All compliance record mutations (create, update, delete, sync) are logged with:
- Actor (username)
- IP address
- Old and new values (JSON diff)
- Timestamp

---

## 8. Data Flow

### 8.1 Sync Trigger Flow

```
User clicks "Sync Now"
    │
    ├── Frontend: POST /api/sync/trigger
    │
    ├── Backend: sync_wazuh_alerts()
    │   │
    │   ├── 1. Find last synced alert timestamp
    │   │
    │   ├── 2. Pre-load existing wazuh_ids into memory set
    │   │
    │   ├── 3. Scroll API: Fetch ALL new alerts from OpenSearch
    │   │   ├── Initial: POST /wazuh-alerts-*/_search?scroll=2m
    │   │   └── Pages:   POST /_search/scroll (until exhausted)
    │   │
    │   ├── 4. For each alert batch (200):
    │   │   ├── Skip duplicates (in-memory set check)
    │   │   ├── Parse timestamp, rule, agent
    │   │   ├── Store in wazuh_alerts table
    │   │   ├── Map rule.groups → CSCRF control IDs
    │   │   ├── Upsert compliance_records (alert level → status)
    │   │   └── Commit batch
    │   │
    │   ├── 5. Assess API-based controls:
    │   │   ├── GET /syscollector/{agent}/hardware → ID.AM-01, DA.CM-04
    │   │   ├── GET /syscollector/{agent}/packages → ID.AM-01
    │   │   ├── GET /syscollector/{agent}/ports → PR.AC-09
    │   │   ├── Indexer: Check ids/suricata alerts → PR.AC-10, DA.CM-05
    │   │   └── Indexer: Check web/attack alerts → PR.AC-07, PR.PT-02
    │   │
    │   └── 6. Write audit log, return count
    │
    └── Frontend: Refresh dashboard data
```

### 8.2 Compliance Status Calculation

```
For each control in framework:
    │
    ├── Query: Latest ComplianceRecord WHERE control_id = X
    │          ORDER BY created_at DESC, LIMIT 1
    │
    ├── If record exists → use record.status
    │   ├── "pass"         → green badge
    │   ├── "partial"      → yellow badge
    │   ├── "fail"         → red badge
    │   └── "not_assessed" → gray badge
    │
    └── If no record → "not_assessed"
```

---

## 9. Infrastructure

### 9.1 Development Environment

| Component      | Location                 | Details                  |
|----------------|--------------------------|--------------------------|
| Backend        | localhost:8000           | FastAPI + uvicorn --reload |
| Frontend       | localhost:3000           | Next.js dev server       |
| Database       | backend/data/secai.db    | SQLite file              |
| Wazuh Manager  | 192.168.56.2:55000       | VirtualBox VM            |
| Wazuh Indexer  | 192.168.56.2:9200        | OpenSearch on same VM    |
| Wazuh Dashboard| 192.168.56.2:443         | Wazuh web UI             |

### 9.2 VM Specifications

- **Hypervisor:** VirtualBox (host-only adapter)
- **OS:** Ubuntu 22.04.5 LTS
- **CPU:** 6 cores (Intel i7-9750H)
- **RAM:** 7 GB
- **Network:** 192.168.56.2 (host-only), SSH key auth
- **Services:** Wazuh Manager, Wazuh Indexer, Wazuh Dashboard (all-in-one)

---

## 10. Current Metrics

| Metric                     | Value      |
|----------------------------|------------|
| Total CSCRF controls       | 75         |
| Automated controls         | 32 (42.7%) |
| Manual controls            | 43 (57.3%) |
| Total alerts in indexer    | 6,831      |
| Alerts synced to DB        | 6,831 (100%) |
| Controls assessed (auto)   | 32/32 (100%) |
| Passing controls           | 17         |
| Partial controls           | 15         |
| Failing controls           | 0          |
| Not assessed               | 43 (all manual) |
| Overall compliance score   | ~33%       |
| Wazuh rule groups mapped   | 22         |
| Unique Wazuh rule groups in alerts | 25  |
| Backend LOC                | ~3,100     |
| Frontend LOC               | ~2,050     |
| API endpoints              | 15         |
| Database tables            | 5          |

---

## 11. Known Limitations

1. **SQLite** — Single-writer, no concurrent access. Must migrate to PostgreSQL for production.
2. **TLS verification disabled** — Wazuh connections use `verify=False`. Production should use proper CA certificates.
3. **No automated scheduling** — Sync is manual (button click). Needs a cron/background scheduler for periodic sync.
4. **No multi-tenancy** — Single-tenant design. CaaS model requires tenant isolation.
5. **No evidence upload** — Manual controls have no file upload mechanism for compliance evidence.
6. **Alert retention** — All raw alerts stored in SQLite with full JSON. Will grow unbounded without archival policy.
7. **Single Wazuh instance** — Hardcoded to one Wazuh deployment. Multi-agent/multi-site not supported.
8. **No email/notification** — No alerting when compliance status changes or controls fail.

---

## 12. Pending Work

### High Priority
- [ ] Manual attestation system for 43 non-automated controls (evidence upload, due dates, reviewer workflow)
- [ ] Automated sync scheduler (cron-based, configurable interval)
- [ ] PostgreSQL migration for production deployment

### Medium Priority
- [ ] Multi-tenancy (tenant isolation, per-tenant Wazuh connections)
- [ ] Notification system (email/Slack on compliance status changes)
- [ ] PDF compliance report generation (SEBI submission format)
- [ ] Role-based access control (admin, auditor, viewer roles)
- [ ] Historical compliance trend tracking and charting

### Low Priority
- [ ] Kubernetes deployment manifests
- [ ] CI/CD pipeline
- [ ] SBOM generation integration (partially automate ID.SC-02)
- [ ] Backup verification scripts (partially automate PR.DS-02)
- [ ] Wazuh custom rule development for uncovered rule groups

---

## 13. Applicable SEBI Circular

**Circular:** SEBI/HO/ITD-1/ITD_CSC_EXT/P/CIR/2024/113
**Date:** August 20, 2024
**Subject:** Cyber Security and Cyber Resilience Framework (CSCRF) for SEBI Regulated Entities
**Applicability Tiers:**
- MII (Market Infrastructure Institutions)
- Qualified RE (Regulated Entities)
- Mid-size RE
- Small-size RE
- Self-certification RE

---

*Report generated: 22 April 2026*
*SecAi v1.0.0*
