
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import Base, engine
from app import models  # noqa: F401

# ===== Database =====
Base.metadata.create_all(bind=engine)

# ===== FastAPI Application =====
app = FastAPI(
    title="VulnHunter AI",
    description="Agentic AI-Powered Vulnerability Research Platform",
    version="1.0.0",
)

# ===== CORS =====
origins = [
    o.strip()
    for o in settings.CORS_ORIGINS.split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ===== Existing Routers =====
from app.api import (  # noqa: E402
    auth,
    scans,
    dashboard,
    recon,
    admin,
)

# ===== New Network Intelligence Router =====
# Your screenshot shows:
# backend/app/intelligence.py
from app.intelligence import router as intelligence_router  # noqa: E402

app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(dashboard.router)
app.include_router(recon.router)
app.include_router(admin.router)

# NEW: Network Intelligence
app.include_router(intelligence_router)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "vulnhunter-api",
    }


@app.get("/api/health")
def api_health():
    return {
        "status": "ok",
        "service": "vulnhunter-api",
    }
from app.api import agent as agent_api
app.include_router(agent_api.router)