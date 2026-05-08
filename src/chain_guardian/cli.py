from __future__ import annotations

import argparse
import json
from pathlib import Path

from .fixtures import fixture_path
from .reporting import write_report_bundle
from .scanner import scan_repository


def main() -> None:
    parser = argparse.ArgumentParser(description="CI/CD Supply Chain Guardian scanner")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a repository path")
    scan_parser.add_argument("path", help="Target repository path")
    scan_parser.add_argument("--json", action="store_true", help="Print JSON output")

    fixture_parser = subparsers.add_parser("fixture", help="Scan a bundled fixture")
    fixture_parser.add_argument("fixture_id", help="Fixture identifier")
    fixture_parser.add_argument("--write", action="store_true", help="Write JSON and HTML reports into reports/generated")

    args = parser.parse_args()

    if args.command == "scan":
        report = scan_repository(args.path)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"{report['repository']['name']}: risk={report['risk_score']} posture={report['risk_posture']}")
        return

    report = scan_repository(fixture_path(args.fixture_id))
    if args.write:
        outputs = write_report_bundle(report, Path("reports/generated"), args.fixture_id)
        print(json.dumps({key: str(value) for key, value in outputs.items()}, indent=2))
    else:
        print(json.dumps(report, indent=2))

