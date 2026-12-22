from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AssetCreate(BaseModel):
    external_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=253)
    environment: Literal["production", "staging", "development", "test", "unknown"] = "unknown"
    criticality: int = Field(default=3, ge=1, le=5)
    internet_exposed: bool = False


class AssetRead(AssetCreate):
    id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class FindingCreate(BaseModel):
    asset_id: str = Field(min_length=1, max_length=36)
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$", max_length=20)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    known_exploited: bool = False
    source: str = Field(default="manual", min_length=1, max_length=64)
    source_ref: str | None = Field(default=None, max_length=256)


class FindingRead(FindingCreate):
    id: str
    observed_at: datetime
    model_config = ConfigDict(from_attributes=True)


class PriorityRead(BaseModel):
    finding_id: str
    score: int
    priority: Literal["critical", "high", "medium", "low", "unrated"]
    factors: list[str]
    caveat: str = "Workflow prioritization only; not a probability of compromise."
