from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from .research import research_summary

SEVERITY_WEIGHT = {"low": 5, "medium": 11, "high": 18, "critical": 26}
SECRET_PATTERN = re.compile(r"secrets\.([A-Za-z0-9_]+)")
UNTRUSTED_CONTEXT_PATTERN = re.compile(
    r"github\.event\.(pull_request|issue|comment|discussion)[^}\n]*\.(title|body|head\.ref|label\.name)",
    re.IGNORECASE,
)


def _yaml_load(text: str) -> dict[str, Any]:
    parsed = yaml.safe_load(text) or {}
    if True in parsed and "on" not in parsed:
        parsed["on"] = parsed[True]
    return parsed


def _normalize_triggers(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(item) for item in raw]
    if isinstance(raw, dict):
        return [str(item) for item in raw.keys()]
    return [str(raw)]


def _is_sha_pinned(ref: str) -> bool:
    if "@" not in ref:
        return False
    candidate = ref.rsplit("@", 1)[-1]
    return bool(re.fullmatch(r"[0-9a-fA-F]{40}", candidate))


def _new_finding(
    rule_id: str,
    severity: str,
    title: str,
    file: str,
    summary: str,
    remediation: str,
    tags: list[str],
    line: int | None = None,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "file": file,
        "line": line,
        "summary": summary,
        "remediation": remediation,
        "tags": tags,
    }


def _score(findings: list[dict[str, Any]], metrics: dict[str, int]) -> tuple[int, str]:
    base = sum(SEVERITY_WEIGHT[item["severity"]] for item in findings)
    base += min(metrics["secret_references"] * 2, 12)
    base += min(metrics["publish_flows"] * 4, 14)
    base += min(metrics["mutable_action_refs"] * 3, 12)
    score = min(100, base)
    if score >= 75:
        posture = "critical"
    elif score >= 50:
        posture = "high"
    elif score >= 24:
        posture = "medium"
    else:
        posture = "low"
    return score, posture


def _attack_paths(findings: list[dict[str, Any]], metrics: dict[str, int]) -> list[str]:
    findings_by_rule = {item["rule_id"] for item in findings}
    paths: list[str] = []
    if "GH002" in findings_by_rule and "GH003" in findings_by_rule:
        paths.append(
            "Untrusted pull request code can enter a job with write-capable GITHUB_TOKEN permissions, enabling repository and release tampering."
        )
    if "GH001" in findings_by_rule and metrics["publish_flows"] > 0:
        paths.append(
            "Mutable third-party actions can be silently repointed to malicious commits and then inherit release credentials during publish jobs."
        )
    if "PK001" in findings_by_rule:
        paths.append(
            "Install-time hooks can execute before application code, turning developer machines and CI runners into secret-harvesting pivot points."
        )
    if "GH007" in findings_by_rule:
        paths.append(
            "Long-lived registry secrets in workflows create a reuse path for attackers to republish poisoned packages after one successful compromise."
        )
    if not paths:
        paths.append("No high-confidence chained attack path was detected from the current ruleset.")
    return paths


def _scan_workflow(path: Path, root: Path) -> tuple[list[dict[str, Any]], dict[str, int], dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    document = _yaml_load(text)
    relative = path.relative_to(root).as_posix()
    findings: list[dict[str, Any]] = []
    metrics = {
        "workflow_files": 1,
        "secret_references": len(SECRET_PATTERN.findall(text)),
        "publish_flows": 0,
        "mutable_action_refs": 0,
    }
    triggers = _normalize_triggers(document.get("on"))
    jobs = document.get("jobs") or {}

    if "pull_request_target" in triggers:
        findings.append(
            _new_finding(
                "GH002",
                "critical",
                "pull_request_target exposed to CI execution",
                relative,
                "This workflow runs in the security context of the base repository while processing untrusted pull request input.",
                "Prefer pull_request, isolate untrusted jobs, and never combine privileged tokens with attacker-controlled code paths.",
                ["github-actions", "trigger", "ci-cd"],
            )
        )

    if "permissions" not in document:
        findings.append(
            _new_finding(
                "GH006",
                "medium",
                "Workflow has no explicit top-level permissions block",
                relative,
                "Without an explicit permissions block, the default token scope may remain broader than reviewers expect.",
                "Declare least-privilege permissions at workflow or job scope and narrow write access to only the release step that needs it.",
                ["permissions", "github-token"],
            )
        )

    workflow_record = {"file": relative, "triggers": triggers, "jobs": len(jobs)}

    for job_name, job in jobs.items():
        permissions = job.get("permissions", document.get("permissions"))
        if permissions == "write-all":
            findings.append(
                _new_finding(
                    "GH003",
                    "high",
                    f"Job `{job_name}` uses write-all token permissions",
                    relative,
                    "A write-all token dramatically increases the blast radius of any step compromise.",
                    "Use an explicit permissions map and keep write scopes to the narrowest possible job.",
                    ["permissions", "github-token"],
                )
            )
        elif isinstance(permissions, dict):
            risky_writes = [key for key, value in permissions.items() if str(value) == "write" and key in {"actions", "contents", "packages", "deployments", "pull-requests"}]
            if len(risky_writes) >= 2:
                findings.append(
                    _new_finding(
                        "GH003",
                        "high",
                        f"Job `{job_name}` has broad write scopes",
                        relative,
                        f"The job grants write permissions to {', '.join(risky_writes)}, which can help attackers tamper with releases and workflows.",
                        "Split risky operations into isolated jobs and remove write scopes from analysis or PR-execution paths.",
                        ["permissions", "github-token"],
                    )
                )

        if job.get("secrets") == "inherit":
            findings.append(
                _new_finding(
                    "GH005",
                    "high",
                    f"Job `{job_name}` inherits all caller secrets",
                    relative,
                    "Reusable workflow secret inheritance expands blast radius and makes secret reachability harder to review.",
                    "Pass only the exact secrets required, or migrate the workflow to OIDC-based federation where possible.",
                    ["secrets", "reusable-workflow"],
                )
            )

        for step_index, step in enumerate(job.get("steps", []), start=1):
            uses = str(step.get("uses", "")).strip()
            run = str(step.get("run", "")).strip()
            step_file = f"{relative}#job={job_name}:step={step_index}"

            if uses:
                if uses.startswith("docker://") and "@sha256:" not in uses:
                    findings.append(
                        _new_finding(
                            "GH008",
                            "medium",
                            f"Container action in `{job_name}` is not digest pinned",
                            step_file,
                            "Docker-based actions pinned only by tag can drift or be overwritten without a visible workflow diff.",
                            "Pin docker actions to immutable digests.",
                            ["container", "mutable-dependency"],
                        )
                    )
                elif not _is_sha_pinned(uses):
                    metrics["mutable_action_refs"] += 1
                    findings.append(
                        _new_finding(
                            "GH001",
                            "high",
                            f"Action reference in `{job_name}` is mutable",
                            step_file,
                            f"`{uses}` is pinned to a tag or branch rather than a full commit SHA.",
                            "Pin every third-party action to a full-length commit SHA and review updates as explicit diffs.",
                            ["github-actions", "mutable-dependency"],
                        )
                    )

                if uses.startswith("actions/checkout@"):
                    persist = (step.get("with") or {}).get("persist-credentials")
                    if str(persist).lower() != "false":
                        findings.append(
                            _new_finding(
                                "GH004",
                                "medium",
                                f"`actions/checkout` keeps credentials in `{job_name}`",
                                step_file,
                                "Persisted credentials can be reused by later compromised steps to push commits or modify tags.",
                                "Set `persist-credentials: false` unless repository writes are explicitly required.",
                                ["checkout", "credentials"],
                            )
                        )

            if run:
                lowered = run.lower()
                if UNTRUSTED_CONTEXT_PATTERN.search(run):
                    findings.append(
                        _new_finding(
                            "GH009",
                            "critical",
                            f"Untrusted event data reaches shell execution in `{job_name}`",
                            step_file,
                            "User-controlled event fields are interpolated into a shell command, which is a classic GitHub Actions injection path.",
                            "Move event fields into structured action inputs or sanitize them before use; never shell-evaluate raw PR metadata.",
                            ["script-injection", "github-actions"],
                        )
                    )

                if ("curl " in lowered or "wget " in lowered) and ("| bash" in lowered or "| sh" in lowered or "invoke-expression" in lowered):
                    findings.append(
                        _new_finding(
                            "GH010",
                            "high",
                            f"Remote script bootstrap detected in `{job_name}`",
                            step_file,
                            "Directly piping remote content into a shell collapses provenance, reviewability, and policy control.",
                            "Download artifacts separately, verify them, and execute only reviewed, pinned assets.",
                            ["remote-execution", "provenance"],
                        )
                    )

                if any(token in lowered for token in ["npm publish", "pnpm publish", "yarn npm publish", "twine upload", "docker push", "gh release create"]):
                    metrics["publish_flows"] += 1
                    if "secrets." in run or "NODE_AUTH_TOKEN" in text or "TWINE_PASSWORD" in text or "PYPI_API_TOKEN" in text:
                        findings.append(
                            _new_finding(
                                "GH007",
                                "critical",
                                f"Long-lived publish credential path in `{job_name}`",
                                step_file,
                                "This publish lane appears to rely on stored tokens or passwords rather than short-lived federated identity.",
                                "Adopt OIDC or trusted publishing for registries and remove static publish tokens from workflow secrets.",
                                ["publishing", "oidc", "registry"],
                            )
                        )

    return findings, metrics, workflow_record


def _scan_package_json(path: Path, root: Path) -> tuple[list[dict[str, Any]], dict[str, int], dict[str, Any]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []
    metrics = {"package_files": 1}
    relative = path.relative_to(root).as_posix()
    scripts = document.get("scripts") or {}
    suspicious = [name for name in ("preinstall", "postinstall", "install", "prepare") if name in scripts]

    for script_name in suspicious:
        severity = "critical" if script_name in {"preinstall", "postinstall"} else "medium"
        findings.append(
            _new_finding(
                "PK001",
                severity,
                f"{script_name} hook present in package.json",
                relative,
                f"`{script_name}` executes during package installation and is a common malware launch point in npm compromises.",
                "Eliminate install-time hooks when possible or constrain them to internal build pipelines with explicit review.",
                ["npm", "install-hook"],
            )
        )

    package_record = {
        "file": relative,
        "type": "package.json",
        "install_hooks": suspicious,
    }
    return findings, metrics, package_record


def _scan_requirements(path: Path, root: Path) -> tuple[list[dict[str, Any]], dict[str, int], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    metrics = {"package_files": 1}
    relative = path.relative_to(root).as_posix()
    direct_urls = []
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        normalized = line.strip()
        if not normalized or normalized.startswith("#"):
            continue
        if "git+" in normalized or "http://" in normalized or "https://" in normalized:
            direct_urls.append(normalized)
            findings.append(
                _new_finding(
                    "PK002",
                    "medium",
                    "Direct URL dependency in requirements.txt",
                    relative,
                    "URL-based Python dependencies bypass normal index trust and can be silently replaced upstream.",
                    "Pin to reviewed releases with hashes or move to an internal artifact registry.",
                    ["python", "dependency"],
                    line=index,
                )
            )
    package_record = {
        "file": relative,
        "type": "requirements.txt",
        "direct_urls": direct_urls,
    }
    return findings, metrics, package_record


def _scan_dockerfile(path: Path, root: Path) -> tuple[list[dict[str, Any]], dict[str, int], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    metrics = {"package_files": 1}
    relative = path.relative_to(root).as_posix()
    bases = []
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if stripped.upper().startswith("FROM "):
            image = stripped.split(maxsplit=1)[1]
            bases.append(image)
            if "@sha256:" not in image:
                findings.append(
                    _new_finding(
                        "PK003",
                        "medium",
                        "Docker base image is tag pinned only",
                        relative,
                        "Tag-only base images can drift over time and make builds non-reproducible.",
                        "Pin release-critical images to immutable digests.",
                        ["docker", "reproducibility"],
                        line=index,
                    )
                )
    package_record = {"file": relative, "type": "Dockerfile", "base_images": bases}
    return findings, metrics, package_record


def scan_repository(target: str | Path) -> dict[str, Any]:
    root = Path(target).resolve()
    findings: list[dict[str, Any]] = []
    workflow_records: list[dict[str, Any]] = []
    package_records: list[dict[str, Any]] = []
    metrics = {
        "workflow_files": 0,
        "package_files": 0,
        "secret_references": 0,
        "publish_flows": 0,
        "mutable_action_refs": 0,
    }

    for workflow_path in root.rglob("*.yml"):
        if ".github" in workflow_path.parts and "workflows" in workflow_path.parts:
            wf_findings, wf_metrics, workflow_record = _scan_workflow(workflow_path, root)
            findings.extend(wf_findings)
            workflow_records.append(workflow_record)
            for key, value in wf_metrics.items():
                metrics[key] += value

    for workflow_path in root.rglob("*.yaml"):
        if ".github" in workflow_path.parts and "workflows" in workflow_path.parts:
            wf_findings, wf_metrics, workflow_record = _scan_workflow(workflow_path, root)
            findings.extend(wf_findings)
            workflow_records.append(workflow_record)
            for key, value in wf_metrics.items():
                metrics[key] += value

    for package_path in root.rglob("package.json"):
        pkg_findings, pkg_metrics, package_record = _scan_package_json(package_path, root)
        findings.extend(pkg_findings)
        package_records.append(package_record)
        metrics["package_files"] += pkg_metrics["package_files"]

    for requirements_path in root.rglob("requirements.txt"):
        req_findings, req_metrics, package_record = _scan_requirements(requirements_path, root)
        findings.extend(req_findings)
        package_records.append(package_record)
        metrics["package_files"] += req_metrics["package_files"]

    for dockerfile in root.rglob("Dockerfile"):
        docker_findings, docker_metrics, package_record = _scan_dockerfile(dockerfile, root)
        findings.extend(docker_findings)
        package_records.append(package_record)
        metrics["package_files"] += docker_metrics["package_files"]

    findings.sort(key=lambda item: (SEVERITY_WEIGHT[item["severity"]], item["rule_id"]), reverse=True)
    risk_score, risk_posture = _score(findings, metrics)
    research = research_summary()
    summary = (
        f"{root.name} contains {len(findings)} findings across {metrics['workflow_files']} workflows and "
        f"{metrics['package_files']} package surfaces. The current risk posture is {risk_posture}."
    )

    return {
        "repository": {
            "name": root.name,
            "path": str(root),
        },
        "summary": summary,
        "risk_score": risk_score,
        "risk_posture": risk_posture,
        "metrics": metrics,
        "workflows": workflow_records,
        "packages": package_records,
        "findings": findings,
        "attack_paths": _attack_paths(findings, metrics),
        "research": research,
    }

