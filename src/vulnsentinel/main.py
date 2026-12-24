import base64
import binascii
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy import and_, case, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vulnsentinel.config import get_settings
from vulnsentinel.database import get_session
from vulnsentinel.imports import router as import_router
from vulnsentinel.intel import router as intel_router
from vulnsentinel.models import Asset, Finding
from vulnsentinel.risk import calculate_priority
from vulnsentinel.schemas import (
    AssetCreate,
    AssetPage,
    AssetPageItem,
    AssetRead,
    AssetUpdate,
    DashboardFindingRead,
    DashboardRead,
    DashboardSummary,
    FindingCreate,
    FindingPage,
    FindingPageItem,
    FindingRead,
    FindingUpdate,
    PriorityRead,
)

settings = get_settings()
logging.basicConfig(level=settings.log_level.upper())
logger = logging.getLogger("vulnsentinel")


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("application_started", extra={"environment": settings.app_env})
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Explainable vulnerability exposure and remediation prioritization.",
)
app.include_router(import_router, prefix="/api/v1")
app.include_router(intel_router, prefix="/api/v1")


@app.get("/health/live", tags=["health"])
def live() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready", tags=["health"])
def ready(session: Session = Depends(get_session)) -> dict[str, str]:
    session.execute(text("SELECT 1"))
    return {"status": "ready"}


def encode_cursor(data: dict[str, str]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")


def decode_cursor(cursor: str) -> dict[str, str]:
    try:
        value = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except (ValueError, binascii.Error, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=422, detail="Invalid pagination cursor") from exc
    if not isinstance(value, dict):
        raise HTTPException(status_code=422, detail="Invalid pagination cursor")
    return value


def sql_priority_band():
    risk = (
        func.coalesce(Finding.cvss_score * 6, 0)
        + (Asset.criticality - 1) * 5
        + case((Asset.internet_exposed.is_(True), 10), else_=0)
        + case((Finding.known_exploited.is_(True), 20), else_=0)
    )
    score = case((func.round(risk) > 100, 100), else_=func.round(risk))
    return case(
        (Finding.cvss_score.is_(None), "unrated"),
        (score >= 80, "critical"),
        (score >= 60, "high"),
        (score >= 35, "medium"),
        else_="low",
    )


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


@app.get("/api/v1/assets/page", response_model=AssetPage, tags=["assets"])
def page_assets(
    limit: int = Query(default=50, ge=1, le=500),
    cursor: str | None = None,
    search: str | None = Query(default=None, max_length=253),
    environment: str | None = Query(default=None, max_length=32),
    session: Session = Depends(get_session),
) -> AssetPage:
    stmt = select(Asset).order_by(Asset.hostname, Asset.id)
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(or_(Asset.hostname.ilike(term), Asset.external_id.ilike(term)))
    if environment:
        stmt = stmt.where(Asset.environment == environment)
    if cursor:
        data = decode_cursor(cursor)
        hostname, asset_id = data.get("hostname"), data.get("id")
        if not hostname or not asset_id:
            raise HTTPException(status_code=422, detail="Invalid asset cursor")
        stmt = stmt.where(or_(Asset.hostname > hostname, and_(Asset.hostname == hostname, Asset.id > asset_id)))
    rows = list(session.scalars(stmt.limit(limit + 1)))
    has_more = len(rows) > limit
    rows = rows[:limit]
    ids = [asset.id for asset in rows]
    rank_expr = case(
        (sql_priority_band() == "critical", 4),
        (sql_priority_band() == "high", 3),
        (sql_priority_band() == "medium", 2),
        (sql_priority_band() == "low", 1),
        else_=0,
    )
    stats: dict[str, tuple[int, int]] = {}
    if ids:
        result = session.execute(
            select(Finding.asset_id, func.count(Finding.id), func.max(rank_expr))
            .join(Asset, Finding.asset_id == Asset.id)
            .where(Finding.asset_id.in_(ids))
            .group_by(Finding.asset_id)
        )
        stats = {asset_id: (count, rank or 0) for asset_id, count, rank in result}
    rank_band = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unrated"}
    items = [
        AssetPageItem(
            asset=asset,
            finding_count=stats.get(asset.id, (0, 0))[0],
            highest_priority=rank_band[stats[asset.id][1]] if asset.id in stats else None,
        )
        for asset in rows
    ]
    next_cursor = encode_cursor({"hostname": rows[-1].hostname, "id": rows[-1].id}) if has_more and rows else None
    return AssetPage(items=items, next_cursor=next_cursor)


@app.get("/api/v1/assets/{asset_id}", response_model=AssetRead, tags=["assets"])
def get_asset(asset_id: str, session: Session = Depends(get_session)) -> Asset:
    asset = session.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


@app.patch("/api/v1/assets/{asset_id}", response_model=AssetRead, tags=["assets"])
def update_asset(asset_id: str, payload: AssetUpdate, session: Session = Depends(get_session)) -> Asset:
    asset = session.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    changes = payload.model_dump(exclude_unset=True)
    nullable = {"asset_type", "operating_system", "owner", "business_unit"}
    if any(value is None for key, value in changes.items() if key not in nullable):
        raise HTTPException(status_code=422, detail="Required asset fields cannot be null")
    for field, value in changes.items():
        setattr(asset, field, value)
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
    search: str | None = Query(default=None, max_length=253),
    session: Session = Depends(get_session),
) -> list[Asset]:
    stmt = select(Asset).order_by(Asset.hostname, Asset.id)
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(or_(Asset.hostname.ilike(term), Asset.external_id.ilike(term)))
    return list(session.scalars(stmt.offset(offset).limit(limit)))


@app.post("/api/v1/findings", response_model=FindingRead, status_code=status.HTTP_201_CREATED, tags=["findings"])
def create_finding(payload: FindingCreate, session: Session = Depends(get_session)) -> Finding:
    if session.get(Asset, payload.asset_id) is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    values = payload.model_dump(exclude={"opened_at", "detected_at"})
    if payload.opened_at is not None:
        values["opened_at"] = payload.opened_at
    if payload.detected_at is not None:
        values["detected_at"] = payload.detected_at
    finding = Finding(**values)
    session.add(finding)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status_code=409, detail="Finding already exists for this asset and CVE") from exc
    session.refresh(finding)
    return finding


@app.patch("/api/v1/findings/{finding_id}", response_model=FindingRead, tags=["findings"])
def update_finding(
    finding_id: str, payload: FindingUpdate, session: Session = Depends(get_session)
) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    changes = payload.model_dump(exclude_unset=True)
    nullable = {"cvss_score", "source_ref", "remediated_at", "fixed_at"}
    if any(value is None for key, value in changes.items() if key not in nullable):
        raise HTTPException(status_code=422, detail="Finding fields cannot be null")
    timeline = [
        changes.get("opened_at", finding.opened_at),
        changes.get("detected_at", finding.detected_at),
        changes.get("remediated_at", finding.remediated_at),
        changes.get("fixed_at", finding.fixed_at),
    ]
    present_dates = [value for value in timeline if value is not None]
    if any(later < earlier for earlier, later in zip(present_dates, present_dates[1:])):
        raise HTTPException(status_code=422, detail="Finding dates must follow opened, detected, remediated, fixed order")
    new_asset_id = changes.get("asset_id", finding.asset_id)
    if session.get(Asset, new_asset_id) is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    for field, value in changes.items():
        setattr(finding, field, value)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status_code=409, detail="Finding already exists for this asset and CVE") from exc
    session.refresh(finding)
    return finding


@app.get("/api/v1/findings/page", response_model=FindingPage, tags=["findings"])
def page_findings(
    limit: int = Query(default=50, ge=1, le=500),
    cursor: str | None = None,
    search: str | None = Query(default=None, max_length=64),
    lifecycle: str | None = Query(default=None, pattern="^(open|remediated|fixed)$"),
    session: Session = Depends(get_session),
) -> FindingPage:
    stmt = select(Finding, Asset).join(Asset, Finding.asset_id == Asset.id).order_by(
        Finding.observed_at.desc(), Finding.id.desc()
    )
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(or_(Finding.cve_id.ilike(term), Asset.hostname.ilike(term), Asset.external_id.ilike(term)))
    if lifecycle == "open":
        stmt = stmt.where(Finding.fixed_at.is_(None), Finding.remediated_at.is_(None))
    elif lifecycle == "remediated":
        stmt = stmt.where(Finding.remediated_at.is_not(None), Finding.fixed_at.is_(None))
    elif lifecycle == "fixed":
        stmt = stmt.where(Finding.fixed_at.is_not(None))
    if cursor:
        data = decode_cursor(cursor)
        try:
            observed = datetime.fromisoformat(data["observed_at"])
            finding_id = data["id"]
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="Invalid finding cursor") from exc
        stmt = stmt.where(
            or_(Finding.observed_at < observed, and_(Finding.observed_at == observed, Finding.id < finding_id))
        )
    rows = list(session.execute(stmt.limit(limit + 1)).all())
    has_more = len(rows) > limit
    rows = rows[:limit]
    items = []
    for finding, asset in rows:
        result = calculate_priority(asset, finding)
        items.append(
            FindingPageItem(
                finding=finding,
                asset=asset,
                priority=PriorityRead(
                    finding_id=finding.id,
                    score=result.score,
                    priority=result.priority,  # type: ignore[arg-type]
                    factors=result.factors,
                ),
            )
        )
    next_cursor = None
    if has_more and rows:
        last = rows[-1][0]
        next_cursor = encode_cursor({"observed_at": last.observed_at.isoformat(), "id": last.id})
    return FindingPage(items=items, next_cursor=next_cursor)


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


@app.get("/api/v1/dashboard/summary", response_model=DashboardSummary, tags=["dashboard"])
def dashboard_summary(session: Session = Depends(get_session)) -> DashboardSummary:
    asset_count = session.scalar(select(func.count()).select_from(Asset)) or 0
    exposed_count = session.scalar(
        select(func.count()).select_from(Asset).where(Asset.internet_exposed.is_(True))
    ) or 0
    environment_counts = {
        environment: count
        for environment, count in session.execute(
            select(Asset.environment, func.count()).group_by(Asset.environment)
        )
    }
    priority_counts = {key: 0 for key in ("critical", "high", "medium", "low", "unrated")}
    priority_expression = sql_priority_band()
    priority_rows = session.execute(
        select(priority_expression, func.count())
        .select_from(Finding)
        .join(Asset)
        .group_by(priority_expression)
    )
    for band, count in priority_rows:
        priority_counts[band] = count
    return DashboardSummary(
        asset_count=asset_count,
        exposed_asset_count=exposed_count,
        environment_counts=environment_counts,
        finding_count=sum(priority_counts.values()),
        priority_counts=priority_counts,
    )


@app.get("/api/v1/dashboard", response_model=DashboardRead, tags=["dashboard"])
def dashboard_data(
    limit: int = Query(default=500, ge=1, le=500),
    session: Session = Depends(get_session),
) -> DashboardRead:
    assets = list(session.scalars(select(Asset).order_by(Asset.hostname).limit(limit)))
    joined = session.execute(
        select(Finding, Asset)
        .join(Asset, Finding.asset_id == Asset.id)
        .order_by(Finding.observed_at.desc())
        .limit(limit)
    ).all()
    findings = []
    for finding, asset in joined:
        result = calculate_priority(asset, finding)
        findings.append(
            DashboardFindingRead(
                finding=FindingRead.model_validate(finding),
                asset=AssetRead.model_validate(asset),
                priority=PriorityRead(
                    finding_id=finding.id,
                    score=result.score,
                    priority=result.priority,  # type: ignore[arg-type]
                    factors=result.factors,
                ),
            )
        )
    return DashboardRead(assets=assets, findings=findings)


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(Path(__file__).parent / "ui" / "index.html")
