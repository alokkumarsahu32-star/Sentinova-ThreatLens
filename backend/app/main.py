from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.v1.auth import router as auth_router
from app.api.v1.indicators import router as indicators_router
from app.api.v1.feeds import router as feeds_router
from app.core.middleware import CorrelationIDMiddleware
from app.workers.scheduler import start_scheduler, stop_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    start_scheduler()
    try:
        yield
    finally:
        stop_scheduler()


app = FastAPI(
    title="ThreatLens API",
    description="Cyber Threat Intelligence Dashboard API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(CorrelationIDMiddleware)

app.include_router(
    auth_router,
    prefix="/api/v1/auth",
    tags=["Authentication"],
)

app.include_router(
    indicators_router,
    prefix="/api/v1/indicators",
    tags=["Indicators"],
)

app.include_router(
    feeds_router,
    prefix="/api/v1/feeds",
    tags=["Threat Feeds"],
)


@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "service": "ThreatLens API",
    }
