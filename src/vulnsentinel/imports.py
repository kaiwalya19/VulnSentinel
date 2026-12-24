import csv
import io
import json
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import ValidationError
from sqlalchemy import func, select, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from vulnsentinel.database import get_session
from vulnsentinel.models import Asset, Finding
from vulnsentinel.schemas import AssetCreate, FindingCreate, ImportResult

router = APIRouter()
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_RECORDS = 100_000
CHUNK_SIZE = 1_000
MAX_REPORTED_ERRORS = 30
ASSET_FIELDS = {"external_id", "hostname", "environment", "criticality", "internet_exposed", "asset_type", "operating_system", "owner", "business_unit"}
FINDING_FIELDS = {
    "asset_id", "asset_external_id", "cve_id", "cvss_score", "known_exploited", "source",
    "source_ref", "opened_at", "detected_at", "remediated_at", "fixed_at",
}


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def read_records(upload: UploadFile) -> Iterator[dict[str, Any]]:
    upload.file.seek(0, 2)
    size = upload.file.tell()
    upload.file.seek(0)
    if size > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="Import files must be 50 MB or smaller")
    suffix = Path(upload.filename or "").suffix.lower()
    if suffix == ".csv":
        text_file = io.TextIOWrapper(upload.file, encoding="utf-8-sig", newline="")
        reader = csv.DictReader(text_file)
        if not reader.fieldnames:
            raise HTTPException(status_code=400, detail="CSV must contain a header row")
        yield from reader
        return
    if suffix == ".json":
        try:
            data = json.loads(upload.file.read().decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="JSON file is invalid or not UTF-8") from exc
        if isinstance(data, dict):
            data = data.get("records", data.get("assets", data.get("findings", data)))
        if not isinstance(data, list):
            raise HTTPException(status_code=400, detail="JSON must be an array or contain a records array")
        if any(not isinstance(item, dict) for item in data):
            raise HTTPException(status_code=400, detail="Every JSON record must be an object")
        yield from data
        return
    raise HTTPException(status_code=415, detail="Supported import formats are .csv and .json")


def normalize_row(row: dict[str, Any], mapping: dict[str, str], fields: set[str]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for name in fields:
        source_name = mapping.get(name, name)
        if source_name in row:
            value = row[source_name]
            if isinstance(value, str) and not value.strip():
                value = None
            if value is not None:
                normalized[name] = value
    return normalized


def chunks(
    records: Iterable[tuple[int, dict[str, Any]]], size: int
) -> Iterator[list[tuple[int, dict[str, Any]]]]:
    batch: list[tuple[int, dict[str, Any]]] = []
    for record in records:
        batch.append(record)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


def insert_for(session: Session, model: type[Asset] | type[Finding]):
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        return pg_insert(model)
    if dialect == "sqlite":
        return sqlite_insert(model)
    raise HTTPException(status_code=501, detail="Bulk import supports PostgreSQL and SQLite")


@router.post("/imports/{kind}", response_model=ImportResult, tags=["imports"])
def import_records(
    kind: Literal["assets", "findings"],
    file: UploadFile = File(...),
    mapping: str | None = Form(default=None),
    session: Session = Depends(get_session),
) -> ImportResult:
    try:
        mapping_data = json.loads(mapping) if mapping else {}
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=422, detail="mapping must be a JSON object") from exc
    if not isinstance(mapping_data, dict) or any(
        not isinstance(key, str) or not isinstance(value, str) for key, value in mapping_data.items()
    ):
        raise HTTPException(status_code=422, detail="mapping must map field names to column names")
    model_fields = ASSET_FIELDS if kind == "assets" else FINDING_FIELDS
    unknown = set(mapping_data) - model_fields
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown mapped fields: {', '.join(sorted(unknown))}")

    source_rows = list(read_records(file))
    if len(source_rows) > MAX_RECORDS:
        raise HTTPException(status_code=413, detail="Import files may contain at most 100,000 records")
    records_read = created = updated = rejected = 0
    errors: list[str] = []

    batch_size = CHUNK_SIZE if session.get_bind().dialect.name == "postgresql" else 100
    first_record_line = 2 if Path(file.filename or "").suffix.lower() == ".csv" else 1
    for batch in chunks(enumerate(source_rows, start=first_record_line), batch_size):
        records_read += len(batch)
        valid: list[tuple[int, Any, dict[str, Any]]] = []
        for line_number, raw in batch:
            normalized = normalize_row(raw, mapping_data, model_fields)
            try:
                if kind == "assets":
                    item = AssetCreate.model_validate(normalized)
                else:
                    validation_data = dict(normalized)
                    if not validation_data.get("asset_id") and validation_data.get("asset_external_id"):
                        validation_data["asset_id"] = "external-reference-pending"
                    item = FindingCreate.model_validate(validation_data)
                valid.append((line_number, item, normalized))
            except ValidationError as exc:
                rejected += 1
                if len(errors) < MAX_REPORTED_ERRORS:
                    errors.append(f"Row {line_number}: {str(exc).splitlines()[0][:180]}")
        if not valid:
            continue

        if kind == "assets":
            rows_by_id: dict[str, dict[str, Any]] = {}
            for _, item, _ in valid:
                rows_by_id[item.external_id] = {
                    "id": str(uuid4()),
                    "external_id": item.external_id,
                    "hostname": item.hostname,
                    "environment": item.environment,
                    "criticality": item.criticality,
                    "internet_exposed": item.internet_exposed,
                    "asset_type": item.asset_type,
                    "operating_system": item.operating_system,
                    "owner": item.owner,
                    "business_unit": item.business_unit,
                    "created_at": now_utc(),
                }
            ids = list(rows_by_id)
            existing = set(session.scalars(select(Asset.external_id).where(Asset.external_id.in_(ids))))
            create_count = sum(external_id not in existing for external_id in ids)
            created += create_count
            updated += len(valid) - create_count
            stmt = insert_for(session, Asset).values(list(rows_by_id.values()))
            stmt = stmt.on_conflict_do_update(
                index_elements=[Asset.external_id],
                set_={
                    "hostname": stmt.excluded.hostname,
                    "environment": stmt.excluded.environment,
                    "criticality": stmt.excluded.criticality,
                    "internet_exposed": stmt.excluded.internet_exposed,
                    "asset_type": stmt.excluded.asset_type,
                    "operating_system": stmt.excluded.operating_system,
                    "owner": stmt.excluded.owner,
                    "business_unit": stmt.excluded.business_unit,
                },
            )
            try:
                session.execute(stmt)
                session.commit()
            except Exception:
                session.rollback()
                raise
            continue

        requested_ids = {item.asset_id for _, item, normalized in valid if not normalized.get("asset_external_id")}
        requested_external = {
            normalized["asset_external_id"]
            for _, _, normalized in valid
            if normalized.get("asset_external_id")
        }
        asset_rows = session.execute(
            select(Asset.id, Asset.external_id).where(
                Asset.id.in_(requested_ids) | Asset.external_id.in_(requested_external)
            )
        ).all() if requested_ids or requested_external else []
        valid_asset_ids = {asset_id for asset_id, _ in asset_rows}
        external_to_id = {external_id: asset_id for asset_id, external_id in asset_rows}
        rows_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        valid_input_count = 0
        for line_number, item, normalized in valid:
            asset_id = (
                external_to_id.get(normalized["asset_external_id"])
                if normalized.get("asset_external_id")
                else item.asset_id
            )
            if not asset_id or asset_id not in valid_asset_ids:
                rejected += 1
                if len(errors) < MAX_REPORTED_ERRORS:
                    errors.append(f"Row {line_number}: asset_id or asset_external_id was not found")
                continue
            valid_input_count += 1
            key = (asset_id, item.cve_id)
            rows_by_key[key] = {
                "id": str(uuid4()),
                "asset_id": asset_id,
                "cve_id": item.cve_id,
                "cvss_score": item.cvss_score,
                "known_exploited": item.known_exploited,
                "source": item.source,
                "source_ref": item.source_ref,
                "opened_at": item.opened_at or now_utc(),
                "detected_at": item.detected_at or now_utc(),
                "remediated_at": item.remediated_at,
                "fixed_at": item.fixed_at,
                "observed_at": now_utc(),
            }
        if not rows_by_key:
            continue
        keys = set(rows_by_key)
        existing_pairs = {
            (asset_id, cve_id)
            for asset_id, cve_id in session.execute(
                select(Finding.asset_id, Finding.cve_id).where(
                    tuple_(Finding.asset_id, Finding.cve_id).in_(list(keys))
                )
            ).all()
        }
        create_count = sum(key not in existing_pairs for key in keys)
        created += create_count
        updated += valid_input_count - create_count
        stmt = insert_for(session, Finding).values(list(rows_by_key.values()))
        stmt = stmt.on_conflict_do_update(
            index_elements=[Finding.asset_id, Finding.cve_id],
            set_={
                "cvss_score": stmt.excluded.cvss_score,
                "known_exploited": stmt.excluded.known_exploited,
                "source": stmt.excluded.source,
                "source_ref": stmt.excluded.source_ref,
                "detected_at": stmt.excluded.detected_at,
                "remediated_at": func.coalesce(stmt.excluded.remediated_at, Finding.remediated_at),
                "fixed_at": func.coalesce(stmt.excluded.fixed_at, Finding.fixed_at),
                "observed_at": stmt.excluded.observed_at,
            },
        )
        try:
            session.execute(stmt)
            session.commit()
        except Exception:
            session.rollback()
            raise

    return ImportResult(
        kind=kind,
        filename=Path(file.filename or "upload").name,
        records_read=records_read,
        created=created,
        updated=updated,
        rejected=rejected,
        errors=errors,
    )
