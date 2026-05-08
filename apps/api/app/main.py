from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from chain_guardian import available_fixtures, fixture_path, research_summary, scan_repository

app = FastAPI(
    title="CI/CD Supply Chain Guardian API",
    version="0.1.0",
    description="API layer for scanning GitHub Actions and package supply-chain risk.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class FixtureRequest(BaseModel):
    fixture_id: str


class PathRequest(BaseModel):
    path: str


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "ci-cd-supply-chain-guardian"}


@app.get("/api/research/summary")
def research() -> dict:
    return research_summary()


@app.get("/api/fixtures")
def fixtures() -> dict:
    return {"fixtures": available_fixtures()}


@app.post("/api/scan/fixture")
def scan_fixture(request: FixtureRequest) -> dict:
    return scan_repository(fixture_path(request.fixture_id))


@app.post("/api/scan/path")
def scan_path(request: PathRequest) -> dict:
    return scan_repository(Path(request.path))
