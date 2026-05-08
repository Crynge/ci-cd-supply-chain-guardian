from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from chain_guardian import available_fixtures, fixture_path, scan_repository, write_report_bundle


def main() -> None:
    output_dir = Path("reports/generated")
    output_dir.mkdir(parents=True, exist_ok=True)
    for fixture in available_fixtures():
        report = scan_repository(fixture_path(fixture["id"]))
        write_report_bundle(report, output_dir, fixture["id"])
    print("Generated report bundles for all fixtures.")


if __name__ == "__main__":
    main()
