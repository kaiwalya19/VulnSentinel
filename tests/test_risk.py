from types import SimpleNamespace

from vulnsentinel.risk import calculate_priority


def test_unrated_finding_is_not_silently_scored():
    asset = SimpleNamespace(criticality=5, internet_exposed=True)
    finding = SimpleNamespace(cvss_score=None, known_exploited=True)
    result = calculate_priority(asset, finding)
    assert result.priority == "unrated"
    assert result.score == 0


def test_risk_factors_are_explainable():
    asset = SimpleNamespace(criticality=4, internet_exposed=True)
    finding = SimpleNamespace(cvss_score=7.5, known_exploited=True)
    result = calculate_priority(asset, finding)
    assert result.priority in {"critical", "high", "medium", "low"}
    assert any("known exploited" in factor for factor in result.factors)
    assert any("Internet-exposed" in factor for factor in result.factors)
