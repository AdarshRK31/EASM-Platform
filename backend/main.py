
from fastapi import FastAPI

from app.database.connection import Base, engine
from app.models import target
from app.routers.targets import router as targets_router
from app.routers.dns import router as dns_router
from app.routers.subdomains import router as subdomains_router


# Create database tables
Base.metadata.create_all(bind=engine)


# Create the FastAPI application
app = FastAPI(
    title="EASM Platform API",
    description="External Attack Surface Management Platform",
    version="1.0.0"
)


# Include target registration routes
app.include_router(targets_router)
app.include_router(dns_router)
app.include_router(subdomains_router)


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
