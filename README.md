# SecAi

SecAi is a compliance-as-a-service dashboard for SEBI CSCRF monitoring. It combines a FastAPI backend, a Next.js frontend, a SQLite-backed data store for the MVP, and Wazuh/OpenSearch integration to automate security control assessment and surface compliance posture in a single dashboard.

## What This Project Does

SecAi helps regulated entities track SEBI CSCRF compliance by:

- Importing and assessing Wazuh alerts and inventory data.
- Mapping security findings to CSCRF controls.
- Combining automated evidence with manual attestations.
- Calculating compliance scores at overall, framework, and domain levels.
- Displaying alerts, violations, audit history, and framework scorecards in a web UI.

Current implementation highlights from the codebase:

- 75 CSCRF controls seeded across 5 NIST functions: Identify, Protect, Detect, Respond, and Recover.
- 32 controls are automated through Wazuh integration.
- 43 controls remain manual governance or attestation items.
- The backend auto-runs Alembic migrations and seeds the CSCRF controls on startup.
- The frontend requires login and stores its token in browser local storage.

## Architecture

The repository is a two-part application:

- `backend/` contains the FastAPI API, SQLAlchemy models, Alembic migrations, Wazuh sync logic, and tests.
- `frontend/` contains the Next.js 14 dashboard UI, charts, auth flow, and API client.

Local runtime defaults are:

- Frontend: `http://localhost:3000`
- Backend: `http://localhost:8000`
- SQLite database: `backend/data/secai.db`

The frontend rewrites `/api/*` requests to the backend during local development, so the dashboard can call the API without hardcoding a different origin.

## Repository Layout

```text
backend/
  alembic/                  Database migrations
  app/                      FastAPI app, models, routers, services
  data/                     SQLite database lives here in local dev
  tests/                    Pytest smoke tests
  requirements.txt          Python dependencies
  Dockerfile                Container image for the backend

frontend/
  src/app/                  Next.js app router pages
  src/components/          Shared UI components
  src/lib/                 API client and TypeScript types
  package.json              Frontend scripts and dependencies
  next.config.mjs           Local API rewrite to the backend
```

## Features

### Dashboard

- Overall compliance score.
- Framework score cards.
- Trend chart for framework scores.
- Top violations list.
- Recent alerts feed.

### Backend API

- Authentication with JWT.
- Dashboard aggregation.
- Framework listing and framework detail endpoints.
- Compliance record CRUD.
- Alert listing and statistics.
- Audit log viewer.
- Wazuh sync trigger, rebuild, and status endpoints.
- Health check endpoint.

### Wazuh Integration

The sync service reads from:

- Wazuh Indexer / OpenSearch for alert-based assessments.
- Wazuh Manager API for inventory and module status checks.

The project currently uses the following score mapping model:

- Alert levels `0-6` map to `pass`.
- Alert levels `7-11` map to `partial`.
- Alert levels `12+` map to `fail`.

The score formula is:

```text
score = (passing + 0.5 × partial) / total × 100
```

## Prerequisites

Install the following before setting up the project:

- Python 3.11 or newer.
- Node.js 18 or newer.
- npm.
- Git.

For full Wazuh synchronization you also need network access to the configured Wazuh Manager and Indexer endpoints.

## Configuration

### Backend Environment Variables

Create `backend/.env` with values similar to the following:

```env
DATABASE_URL=sqlite:///./data/secai.db
SECRET_KEY=change-me

WAZUH_API_URL=https://192.168.56.2:55000
WAZUH_API_USER=wazuh
WAZUH_API_PASSWORD=

WAZUH_INDEXER_URL=https://192.168.56.2:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASSWORD=

ADMIN_USERNAME=admin
ADMIN_PASSWORD=SecAi@2025
ACCESS_TOKEN_EXPIRE_MINUTES=60

SCORE_BAND_CRITICAL=80
SCORE_BAND_HIGH=60
SCORE_BAND_MEDIUM=30

PRIORITY_WINDOW_HOURS=24
PRIORITY_DEFAULT_NO_ALERTS=50

ASSET_POINTS_LOW=0
ASSET_POINTS_MEDIUM=10
ASSET_POINTS_HIGH=20
ASSET_POINTS_CRITICAL=30

THREAT_POINTS_NO_MITRE=0
THREAT_POINTS_MITRE_LOW=15
THREAT_POINTS_MITRE_HIGH=40
```

Notes:

- `backend/app/config.py` reads settings from `.env` in the backend directory.
- The default admin credentials above are development defaults only.
- `DATABASE_URL` defaults to SQLite in `backend/data/secai.db`.

### Frontend Environment Variables

The frontend works out of the box against the local backend, but you can override the API URL if needed:

```env
NEXT_PUBLIC_API_URL=http://localhost:8000/api
```

If this variable is not set, the frontend uses `http://localhost:8000/api` by default.

## Local Development Setup

### 1. Clone the repository

```bash
git clone <repo-url>
cd secai
```

### 2. Start the backend

From the `backend/` directory:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

What happens on backend startup:

- Alembic migrations are applied automatically.
- The CSCRF control seed data is loaded.
- An admin user is ensured.
- CORS is enabled for the local frontend origin.

Backend health check:

```bash
curl http://localhost:8000/api/health
```

### 3. Start the frontend

In a second terminal from the `frontend/` directory:

```bash
cd frontend
npm install
npm run dev
```

Open the dashboard at:

```text
http://localhost:3000
```

### 4. Sign in

The frontend redirects unauthenticated users to `/login`. Use the admin credentials configured in `backend/.env`.

## Production Build

### Frontend production build

```bash
cd frontend
npm run build
npm run start
```

### Backend production run

The backend Dockerfile runs Uvicorn on port `8000`:

```bash
cd backend
docker build -t secai-backend .
docker run --rm -p 8000:8000 --env-file .env secai-backend
```

You can also run Uvicorn directly without Docker:

```bash
cd backend
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Database and Migrations

The backend uses Alembic for schema migrations. The startup flow already runs `alembic upgrade head`, so manual migration commands are usually only needed during development.

Common commands:

```bash
cd backend
alembic upgrade head
alembic revision --autogenerate -m "describe change"
```

The SQLite database file is created in `backend/data/` when the backend starts.

## Testing

### Backend tests

```bash
cd backend
pytest
```

The current test suite includes a smoke test to verify pytest execution.

### Frontend checks

```bash
cd frontend
npm run lint
npm run build
```

## API Overview

The backend exposes its REST API under `/api`.

Key endpoints include:

- `POST /api/auth/login`
- `GET /api/dashboard`
- `GET /api/frameworks`
- `GET /api/frameworks/{id}`
- `GET /api/compliance`
- `POST /api/compliance`
- `PUT /api/compliance/{id}`
- `DELETE /api/compliance/{id}`
- `GET /api/alerts`
- `GET /api/alerts/stats`
- `GET /api/audit`
- `POST /api/sync/trigger`
- `POST /api/sync/rebuild`
- `GET /api/sync/status`
- `GET /api/health`

## Frontend Pages

The current app routes are:

- `/login` for sign-in.
- `/` for the dashboard.
- `/frameworks` for framework summaries.
- `/frameworks/[id]` for framework detail views.
- `/compliance` for compliance records.
- `/alerts` for alert inspection.
- `/audit` for audit history.

## Data Model Summary

The backend schema centers on:

- `frameworks`
- `controls`
- `compliance_records`
- `wazuh_alerts`
- `audit_logs`
- `users`

## How the Scoring Works

SecAi combines manual and automated evidence to produce scores across the dashboard. In the current design:

- Passing controls contribute full value.
- Partial controls contribute half value.
- Failed or not-assessed controls reduce the final score.

The dashboard then rolls these values up into:

- Overall score across all frameworks.
- Framework score for SEBI CSCRF.
- Domain scores across the NIST-aligned functions.

## Troubleshooting

### The frontend keeps redirecting to login

Check that the backend is running and that the login request is succeeding. The frontend stores its token in browser local storage under `secai_token`.

### API calls fail from the frontend

Verify that:

- The backend is listening on port `8000`.
- `NEXT_PUBLIC_API_URL` points to the correct API base URL if you changed it.
- CORS is allowing `http://localhost:3000`.

### Wazuh sync returns no data

Check the configured Wazuh Manager and Indexer URLs and credentials in `backend/.env`. The sync logic expects access to both the Manager API and the Indexer/OpenSearch endpoint.

### Database errors on startup

Make sure the backend has write access to `backend/data/` and that the SQLite file path in `DATABASE_URL` is valid.

## Security Notes

- Change the default secret key before deploying.
- Replace the default admin credentials before production use.
- Store Wazuh and database credentials in environment variables, not in source control.
- Restrict CORS and auth settings for any non-local deployment.

## Suggested Build Order For New Contributors

1. Install Python and Node.js prerequisites.
2. Configure `backend/.env`.
3. Start the backend and confirm `/api/health` returns healthy.
4. Install and run the frontend.
5. Log in with the configured admin account.
6. Verify dashboard data, then trigger sync once Wazuh connectivity is available.

## Project Status Snapshot

As documented in the technical report, the current system state includes:

- 75 seeded CSCRF controls.
- 32 automated controls.
- 43 manual controls.
- Live dashboard pages for compliance and alerts.
- Working backend migrations and startup seeding.

## License

No explicit license file is present in the repository at the time of writing.