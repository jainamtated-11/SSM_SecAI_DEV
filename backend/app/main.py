import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from alembic import command
from alembic.config import Config

from app.database import SessionLocal
from app.routers import alerts, audit, auth, compliance, dashboard, frameworks, sync
from app.routers.auth import ensure_admin_exists
from app.seed.cscrf_controls import seed_cscrf

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown logic."""
    logger.info("Starting SecAi backend...")
    alembic_cfg = Config("alembic.ini")
    command.upgrade(alembic_cfg, "head")
    logger.info("Database migrations applied.")

    db = SessionLocal()
    try:
        seed_cscrf(db)
        ensure_admin_exists(db)
        logger.info("Seed data and admin user ensured.")
    finally:
        db.close()

    yield

    logger.info("Shutting down SecAi backend.")


app = FastAPI(
    title="SecAi - SEBI CSCRF Compliance Dashboard",
    description="Backend API for SecAi compliance monitoring powered by Wazuh.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(frameworks.router)
app.include_router(compliance.router)
app.include_router(alerts.router)
app.include_router(audit.router)
app.include_router(sync.router)


@app.get("/api/health")
async def health_check():
    return {"status": "healthy", "service": "secai-backend"}
