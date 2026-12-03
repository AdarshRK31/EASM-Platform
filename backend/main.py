from fastapi import FastAPI

# Create the FastAPI application
app = FastAPI(
    title="EASM Platform API",
    description="External Attack Surface Management Platform",
    version="1.0.0"
)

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
