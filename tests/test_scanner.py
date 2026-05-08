from pathlib import Path

from chain_guardian.fixtures import fixture_path
from chain_guardian.scanner import scan_repository


def test_risky_fixture_hits_critical_findings() -> None:
    report = scan_repository(fixture_path("team-pcp-style"))
    rule_ids = {finding["rule_id"] for finding in report["findings"]}

    assert report["risk_posture"] == "critical"
    assert "GH002" in rule_ids
    assert "GH001" in rule_ids
    assert "PK001" in rule_ids


def test_hardened_fixture_stays_below_high_risk() -> None:
    report = scan_repository(fixture_path("hardened-oidc-release"))

    assert report["risk_score"] < 50
    assert report["risk_posture"] in {"low", "medium"}

