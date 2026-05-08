from __future__ import annotations

from pathlib import Path


def project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def fixtures_root() -> Path:
    return project_root() / "fixtures"


def available_fixtures() -> list[dict[str, str]]:
    return [
        {
            "id": "team-pcp-style",
            "name": "TeamPCP-style CI/CD compromise path",
            "summary": "Intentionally risky repo with mutable action refs, broad permissions, publish tokens, and suspicious install hooks."
        },
        {
            "id": "hardened-oidc-release",
            "name": "Hardened OIDC release lane",
            "summary": "Reference repo that pins actions, uses trusted publishing, and narrows job permissions."
        },
    ]


def fixture_path(fixture_id: str) -> Path:
    path = fixtures_root() / fixture_id
    if not path.exists():
        raise FileNotFoundError(f"Unknown fixture: {fixture_id}")
    return path

