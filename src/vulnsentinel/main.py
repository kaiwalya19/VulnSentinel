import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query, status
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vulnsentinel.config import get_settings
from vulnsentinel.database import Base, engine, get_session
from vulnsentinel.models import Asset, Finding
from vulnsentinel.risk import calculate_priority
from vulnsentinel.schemas import AssetCreate, AssetRead, FindingCreate, FindingRead, PriorityRead

settings = get_settings()
logging.basicConfig(level=settings.log_level.upper())
logger = logging.getLogger("vulnsentinel")


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Bootstrap convenience only; production schema changes require versioned migrations.
    if settings.app_env == "development":
        Base.metadata.create_all(bind=engine)
    logger.info("application_started", extra={"environment": settings.app_env})
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Explainable vulnerability exposure and remediation prioritization.",
    lifespan=lifespan,
)


@app.get("/health/live", tags=["health"])
def live() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready", tags=["health"])
def ready(session: Session = Depends(get_session)) -> dict[str, str]:
    session.execute(text("SELECT 1"))
    return {"status": "ready"}


@app.post("/api/v1/assets", response_model=AssetRead, status_code=status.HTTP_201_CREATED, tags=["assets"])
def create_asset(payload: AssetCreate, session: Session = Depends(get_session)) -> Asset:
    asset = Asset(**payload.model_dump())
    session.add(asset)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status_code=409, detail="Asset external_id already exists") from exc
    session.refresh(asset)
    return asset


@app.get("/api/v1/assets", response_model=list[AssetRead], tags=["assets"])
def list_assets(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> list[Asset]:
    return list(session.scalars(select(Asset).order_by(Asset.hostname).offset(offset).limit(limit)))


@app.post("/api/v1/findings", response_model=FindingRead, status_code=status.HTTP_201_CREATED, tags=["findings"])
def create_finding(payload: FindingCreate, session: Session = Depends(get_session)) -> Finding:
    if session.get(Asset, payload.asset_id) is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    finding = Finding(**payload.model_dump())
    session.add(finding)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status_code=409, detail="Finding already exists for this asset and CVE") from exc
    session.refresh(finding)
    return finding


@app.get("/api/v1/findings", response_model=list[FindingRead], tags=["findings"])
def list_findings(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> list[Finding]:
    return list(session.scalars(select(Finding).order_by(Finding.observed_at.desc()).offset(offset).limit(limit)))


@app.get("/api/v1/findings/{finding_id}/priority", response_model=PriorityRead, tags=["risk"])
def get_priority(finding_id: str, session: Session = Depends(get_session)) -> PriorityRead:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    asset = session.get(Asset, finding.asset_id)
    if asset is None:
        raise HTTPException(status_code=409, detail="Finding references a missing asset")
    result = calculate_priority(asset, finding)
    return PriorityRead(
        finding_id=finding.id,
        score=result.score,
        priority=result.priority,  # type: ignore[arg-type]
        factors=result.factors,
    )
