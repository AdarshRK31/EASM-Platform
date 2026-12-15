
from fastapi import FastAPI

from app.database.connection import Base, engine
from app.models import target, asset, asset_history, vulnerability

from app.routers.targets import router as targets_router
from app.routers.dns import router as dns_router
from app.routers.subdomains import router as subdomains_router
from app.routers.http_probing import router as http_probing_router
from app.routers.assets import router as assets_router
from app.routers.network_scanning import router as network_scanning_router
from app.routers.discovery import router as discovery_router
from app.routers.vulnerabilities import router as vulnerabilities_router
from app.routers.remediation import router as remediation_router
from app.routers.reports import router as reports_router


# Explicit database initialization.
# This function is not executed automatically during application import.
def initialize_database():
    Base.metadata.create_all(bind=engine)


# Create the FastAPI application
app = FastAPI(
    title="EASM Platform API",
    description="External Attack Surface Management Platform",
    version="1.0.0"
)


# Register API routers
app.include_router(targets_router)
app.include_router(dns_router)
app.include_router(subdomains_router)
app.include_router(http_probing_router)
app.include_router(assets_router)
app.include_router(network_scanning_router)
app.include_router(discovery_router)
app.include_router(vulnerabilities_router)
app.include_router(remediation_router)
app.include_router(reports_router)


# Root endpoint
@app.get("/")
def home():
    return {
        "message": "Welcome to EASM Platform",
        "status": "running"
    }


# Health check endpoint
@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "application": "EASM Platform"
    }
