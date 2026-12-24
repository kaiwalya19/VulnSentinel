"""On-demand enrichment from public vulnerability intelligence sources."""

import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from vulnsentinel.database import get_session
from vulnsentinel.models import Finding

router = APIRouter(tags=["vulnerability intelligence"])
UA = "VulnSentinel/0.1 (on-demand vulnerability enrichment)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_kev_lock = threading.Lock()
_kev_cache: tuple[float, dict[str, dict]] | None = None


def fetch_json(url: str, headers: dict[str, str] | None = None) -> dict:
    request = Request(url, headers={"User-Agent": UA, "Accept": "application/json", **(headers or {})})
    with urlopen(request, timeout=8) as response:
        return json.loads(response.read(8_000_000))


def nvd(cve_id: str) -> dict:
    headers = {}
    if os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    data = fetch_json("https://services.nvd.nist.gov/rest/json/cves/2.0?" + urlencode({"cveId": cve_id}), headers)
    records = data.get("vulnerabilities") or []
    if not records:
        return {"status": "no_match", "message": "NVD returned no record for this CVE."}
    cve = records[0].get("cve", {})
    score = None
    version = None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            cvss = metrics[key][0].get("cvssData", {})
            score, version = cvss.get("baseScore"), cvss.get("version")
            if score is not None:
                break
    description = next((x.get("value") for x in cve.get("descriptions", []) if x.get("lang") == "en"), None)
    return {"status": "ok", "cvss_score": score, "cvss_version": version, "description": description,
            "published": cve.get("published"), "last_modified": cve.get("lastModified"),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}


def get_kev_catalog() -> dict[str, dict]:
    global _kev_cache
    now = monotonic()
    if _kev_cache and now - _kev_cache[0] < 21600:
        return _kev_cache[1]
    with _kev_lock:
        now = monotonic()
        if _kev_cache and now - _kev_cache[0] < 21600:
            return _kev_cache[1]
        data = fetch_json(KEV_URL)
        catalog = {row.get("cveID"): row for row in data.get("vulnerabilities", []) if row.get("cveID")}
        _kev_cache = (now, catalog)
        return catalog


def cisa(cve_id: str) -> dict:
    item = get_kev_catalog().get(cve_id)
    if not item:
        return {"status": "ok", "known_exploited": False, "message": "CVE is not listed in CISA KEV."}
    return {"status": "ok", "known_exploited": True, "vendor": item.get("vendorProject"),
            "product": item.get("product"), "date_added": item.get("dateAdded"),
            "due_date": item.get("dueDate"), "required_action": item.get("requiredAction"),
            "ransomware_use": item.get("knownRansomwareCampaignUse"),
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}


def epss(cve_id: str) -> dict:
    data = fetch_json("https://api.first.org/data/v1/epss?" + urlencode({"cve": cve_id}))
    rows = data.get("data") or []
    if not rows:
        return {"status": "no_match", "message": "FIRST EPSS returned no score."}
    row = rows[0]
    return {"status": "ok", "score": float(row["epss"]), "percentile": float(row["percentile"]),
            "score_date": row.get("date"), "url": "https://www.first.org/epss/"}


def safe_call(fn, cve_id: str) -> dict:
    try:
        return fn(cve_id)
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, KeyError) as exc:
        return {"status": "unavailable", "message": str(exc)[:240] or type(exc).__name__}
    except Exception as exc:  # Keep one provider failure from hiding the other results.
        return {"status": "unavailable", "message": type(exc).__name__}


@router.post("/findings/{finding_id}/enrich", tags=["findings"])
def enrich_finding(finding_id: str, session: Session = Depends(get_session)) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(safe_call, fn, finding.cve_id) for name, fn in
                   (("nvd", nvd), ("cisa_kev", cisa), ("first_epss", epss))}
        sources = {name: future.result() for name, future in futures.items()}
    retrieved = datetime.now(timezone.utc)
    nvd_data, kev_data, epss_data = sources["nvd"], sources["cisa_kev"], sources["first_epss"]
    if nvd_data.get("status") == "ok" and nvd_data.get("cvss_score") is not None:
        finding.cvss_score = nvd_data["cvss_score"]
    if kev_data.get("status") == "ok":
        finding.known_exploited = kev_data["known_exploited"]
    if epss_data.get("status") == "ok":
        finding.epss_score = epss_data["score"]
        finding.epss_percentile = epss_data["percentile"]
    if any(source.get("status") == "ok" for source in sources.values()):
        finding.intel_updated_at = retrieved
        session.commit()
        session.refresh(finding)
    return {"finding": {"id": finding.id, "cve_id": finding.cve_id, "cvss_score": finding.cvss_score,
                        "known_exploited": finding.known_exploited, "epss_score": finding.epss_score,
                        "epss_percentile": finding.epss_percentile, "intel_updated_at": finding.intel_updated_at},
            "retrieved_at": retrieved, "sources": sources}
