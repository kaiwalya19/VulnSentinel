from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

PriorityBand = Literal["critical", "high", "medium", "low", "unrated"]
Environment = Literal["production", "staging", "development", "test", "unknown"]


class AssetCreate(BaseModel):
    external_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=253)
    environment: Environment = "unknown"
    criticality: int = Field(default=3, ge=1, le=5)
    internet_exposed: bool = False
    asset_type: str | None = Field(default=None, max_length=64)
    operating_system: str | None = Field(default=None, max_length=128)
    owner: str | None = Field(default=None, max_length=128)
    business_unit: str | None = Field(default=None, max_length=128)


class AssetUpdate(BaseModel):
    external_id: str | None = Field(default=None, min_length=1, max_length=128)
    hostname: str | None = Field(default=None, min_length=1, max_length=253)
    environment: Environment | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    internet_exposed: bool | None = None
    asset_type: str | None = Field(default=None, max_length=64)
    operating_system: str | None = Field(default=None, max_length=128)
    owner: str | None = Field(default=None, max_length=128)
    business_unit: str | None = Field(default=None, max_length=128)


class AssetRead(AssetCreate):
    id: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class AssetPageItem(BaseModel):
    asset: AssetRead
    finding_count: int
    highest_priority: PriorityBand | None


class AssetPage(BaseModel):
    items: list[AssetPageItem]
    next_cursor: str | None


class FindingCreate(BaseModel):
    asset_id: str = Field(min_length=1, max_length=36)
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$", max_length=20)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    known_exploited: bool = False
    epss_score: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    intel_updated_at: datetime | None = None
    source: str = Field(default="manual", min_length=1, max_length=64)
    source_ref: str | None = Field(default=None, max_length=256)
    opened_at: datetime | None = None
    detected_at: datetime | None = None
    remediated_at: datetime | None = None
    fixed_at: datetime | None = None

    @model_validator(mode="after")
    def validate_timeline(self):
        points = [self.opened_at, self.detected_at, self.remediated_at, self.fixed_at]
        present = [point for point in points if point is not None]
        if any(later < earlier for earlier, later in zip(present, present[1:])):
            raise ValueError("Finding dates must follow opened, detected, remediated, fixed order")
        return self


class FindingUpdate(BaseModel):
    asset_id: str | None = Field(default=None, min_length=1, max_length=36)
    cve_id: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$", max_length=20)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    known_exploited: bool | None = None
    epss_score: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    intel_updated_at: datetime | None = None
    source: str | None = Field(default=None, min_length=1, max_length=64)
    source_ref: str | None = Field(default=None, max_length=256)
    opened_at: datetime | None = None
    detected_at: datetime | None = None
    remediated_at: datetime | None = None
    fixed_at: datetime | None = None


class FindingRead(FindingCreate):
    id: str
    observed_at: datetime
    model_config = ConfigDict(from_attributes=True)


class PriorityRead(BaseModel):
    finding_id: str
    score: int
    priority: PriorityBand
    factors: list[str]
    caveat: str = "Workflow prioritization only; not a probability of compromise."


class FindingPageItem(BaseModel):
    finding: FindingRead
    asset: AssetRead
    priority: PriorityRead


class FindingPage(BaseModel):
    items: list[FindingPageItem]
    next_cursor: str | None


class DashboardFindingRead(BaseModel):
    finding: FindingRead
    asset: AssetRead
    priority: PriorityRead


class DashboardRead(BaseModel):
    assets: list[AssetRead]
    findings: list[DashboardFindingRead]


class DashboardSummary(BaseModel):
    asset_count: int
    exposed_asset_count: int
    environment_counts: dict[str, int]
    finding_count: int
    priority_counts: dict[str, int]


class ImportResult(BaseModel):
    kind: Literal["assets", "findings"]
    filename: str
    records_read: int
    created: int
    updated: int
    rejected: int
    errors: list[str]
