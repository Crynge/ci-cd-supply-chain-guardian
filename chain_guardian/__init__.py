from __future__ import annotations

from pathlib import Path

_IMPL_PATH = Path(__file__).resolve().parents[1] / "src" / "chain_guardian"
__path__ = [str(_IMPL_PATH)]

from .fixtures import available_fixtures, fixture_path
from .reporting import render_html_report, write_report_bundle
from .research import research_summary
from .scanner import scan_repository

__all__ = [
    "available_fixtures",
    "fixture_path",
    "render_html_report",
    "research_summary",
    "scan_repository",
    "write_report_bundle",
]

