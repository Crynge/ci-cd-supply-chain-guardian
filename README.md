# CI/CD Supply Chain Guardian

![Dashboard screenshot](docs/screenshots/dashboard.png)
![Full report screenshot](docs/screenshots/full-report.png)
![Attack paths screenshot](docs/screenshots/attack-paths.png)

**CI/CD Supply Chain Guardian** is a defensive research-to-runtime platform built around the most complex active GitHub and coding-world problem on **May 8, 2026**: the compromise of GitHub Actions and package release pipelines.

It scans GitHub workflow files, release jobs, publish lanes, package install hooks, and container provenance surfaces to identify the exact failure patterns driving the 2026 wave of CI/CD supply-chain attacks.

## Why this repo exists

Current primary-source reporting converges on one hard truth:

- attackers are targeting **CI/CD automation itself**
- mutable workflow dependencies and tag repointing are still common
- static registry secrets remain embedded in release workflows
- malicious package hooks can turn one compromise into downstream propagation

This repo turns that reality into a working system with:

- a Python scanner engine for GitHub Actions and package surfaces
- a FastAPI control plane
- a React dashboard for risk triage and attack-path review
- two fixture repos: one intentionally compromised, one hardened
- JSON and HTML report bundle generation

## What it detects

- mutable third-party action refs not pinned to full SHAs
- `pull_request_target` exposure
- broad `GITHUB_TOKEN` write scopes
- `actions/checkout` credential persistence
- shell injection using untrusted GitHub event fields
- `curl | bash` style bootstrap patterns
- publish jobs using long-lived registry secrets instead of OIDC / trusted publishing
- npm `preinstall` / `postinstall` hooks
- Docker `FROM` images not pinned by digest

## Repo layout

```text
ci-cd-supply-chain-guardian/
|-- apps/
|   |-- api/                 # FastAPI control plane
|   `-- web/                 # React + Vite dashboard
|-- docs/                    # Problem brief, architecture, audit, screenshots
|-- fixtures/                # Risky and hardened sample repos
|-- reports/generated/       # JSON + HTML scan bundles
|-- src/chain_guardian/      # Scanner, research, fixtures, reporting, CLI
|-- tests/                   # Pytest + browser smoke
`-- tools/                   # Report generation helpers
```

## Quick start

### 1. Install Python dependencies

```bash
python -m pip install -r requirements.txt
```

### 2. Install frontend dependencies

```bash
npm run install:web
```

### 3. Generate fixture reports

```bash
python tools/generate_reports.py
```

### 4. Run the API

```bash
python -m uvicorn apps.api.app.main:app --host 127.0.0.1 --port 8010
```

### 5. Run the dashboard

```bash
npm run dev --prefix apps/web
```

## CLI usage

Scan a local repo path:

```bash
python -m chain_guardian scan /path/to/repo --json
```

Scan a bundled fixture and write HTML + JSON outputs:

```bash
python -m chain_guardian fixture team-pcp-style --write
```

## Research basis

The problem framing in this repo is grounded in current May 2026 signals from:

- [GitHub Actions 2026 security roadmap](https://github.blog/news-insights/product-news/whats-coming-to-our-github-actions-2026-security-roadmap/)
- [Securing the open source supply chain across GitHub](https://github.blog/security/supply-chain-security/securing-the-open-source-supply-chain-across-github/)
- [Microsoft on the Trivy compromise](https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/)
- [GitHub Docs: secure use reference](https://docs.github.com/actions/security-guides/security-hardening-for-github-actions?learn=getting_started)
- [GitHub Docs: OIDC in PyPI](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-pypi)
- [The Register on the Mini Shai-Hulud wave](https://www.theregister.com/security/2026/05/01/ongoing-supply-chain-attacks-worm-into-sap-npm-packages/5228837)

More detail is documented in [docs/problem-brief.md](/C:/Users/samee/Documents/Codex/2026-04-23-please-create-a-github-repo-to/ci-cd-supply-chain-guardian/docs/problem-brief.md).
