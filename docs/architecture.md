# Architecture

`ci-cd-supply-chain-guardian` is organized into four layers:

## 1. Scanner core

Located in [src/chain_guardian](/C:/Users/samee/Documents/Codex/2026-04-23-please-create-a-github-repo-to/ci-cd-supply-chain-guardian/src/chain_guardian), the scanner:

- parses GitHub Actions workflows
- inspects token scope and trigger risk
- detects mutable third-party actions and digest-less container references
- identifies publish jobs using long-lived secrets
- inspects `package.json`, `requirements.txt`, and `Dockerfile`
- scores blast radius and synthesizes attack paths

## 2. API layer

Located in [apps/api/app/main.py](/C:/Users/samee/Documents/Codex/2026-04-23-please-create-a-github-repo-to/ci-cd-supply-chain-guardian/apps/api/app/main.py), FastAPI exposes:

- fixture discovery
- local path scanning
- structured research metadata
- JSON results suitable for dashboards or internal automation

## 3. Dashboard

Located in [apps/web/src](/C:/Users/samee/Documents/Codex/2026-04-23-please-create-a-github-repo-to/ci-cd-supply-chain-guardian/apps/web/src), the React client presents:

- threat thesis
- live fixture selection
- risk cards
- workflow/package inventory
- findings board
- chained attack path summaries

## 4. Evidence + fixtures

Located in [fixtures](/C:/Users/samee/Documents/Codex/2026-04-23-please-create-a-github-repo-to/ci-cd-supply-chain-guardian/fixtures) and [reports/generated](/C:/Users/samee/Documents/Codex/2026-04-23-please-create-a-github-repo-to/ci-cd-supply-chain-guardian/reports/generated):

- a deliberately compromised TeamPCP-style fixture
- a hardened OIDC release fixture
- JSON + HTML report bundle generation

