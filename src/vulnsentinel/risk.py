from dataclasses import dataclass

from vulnsentinel.models import Asset, Finding


@dataclass(frozen=True)
class Priority:
    score: int
    priority: str
    factors: list[str]


def calculate_priority(asset: Asset, finding: Finding) -> Priority:
    """Calculate transparent workflow priority; intentionally not a breach probability."""
    if finding.cvss_score is None:
        return Priority(score=0, priority="unrated", factors=["CVSS score unavailable"])

    score = round(finding.cvss_score * 6)
    factors = [f"CVSS {finding.cvss_score:.1f}: +{round(finding.cvss_score * 6)}"]

    criticality_points = (asset.criticality - 1) * 5
    score += criticality_points
    factors.append(f"Asset criticality {asset.criticality}/5: +{criticality_points}")

    if asset.internet_exposed:
        score += 10
        factors.append("Internet-exposed asset: +10")
    if finding.known_exploited:
        score += 20
        factors.append("Listed as known exploited: +20")

    score = min(score, 100)
    band = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"
    return Priority(score=score, priority=band, factors=factors)
