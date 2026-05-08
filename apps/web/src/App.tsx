import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Binary,
  Boxes,
  Fingerprint,
  GitBranch,
  ShieldAlert,
  ShieldCheck,
  Zap
} from "lucide-react";
import { MetricCard } from "./components/MetricCard";

type Source = {
  title: string;
  url: string;
  published: string;
  signal: string;
};

type ResearchSummary = {
  as_of: string;
  problem: string;
  thesis: string;
  why_now: string[];
  sources: Source[];
};

type Fixture = {
  id: string;
  name: string;
  summary: string;
};

type Finding = {
  rule_id: string;
  severity: "low" | "medium" | "high" | "critical";
  title: string;
  file: string;
  summary: string;
  remediation: string;
  tags: string[];
};

type Report = {
  repository: { name: string; path: string };
  summary: string;
  risk_score: number;
  risk_posture: string;
  metrics: {
    workflow_files: number;
    package_files: number;
    secret_references: number;
    publish_flows: number;
    mutable_action_refs: number;
  };
  findings: Finding[];
  attack_paths: string[];
  research: ResearchSummary;
};

const apiBase = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8010";

export default function App() {
  const [research, setResearch] = useState<ResearchSummary | null>(null);
  const [fixtures, setFixtures] = useState<Fixture[]>([]);
  const [selectedFixture, setSelectedFixture] = useState("team-pcp-style");
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function bootstrap() {
      const [researchResponse, fixturesResponse] = await Promise.all([
        fetch(`${apiBase}/api/research/summary`),
        fetch(`${apiBase}/api/fixtures`)
      ]);

      const researchBody = (await researchResponse.json()) as ResearchSummary;
      const fixturesBody = (await fixturesResponse.json()) as { fixtures: Fixture[] };

      setResearch(researchBody);
      setFixtures(fixturesBody.fixtures);
    }

    bootstrap().catch((error) => {
      console.error(error);
    });
  }, []);

  useEffect(() => {
    async function loadReport() {
      setLoading(true);
      const response = await fetch(`${apiBase}/api/scan/fixture`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fixture_id: selectedFixture })
      });
      const body = (await response.json()) as Report;
      setReport(body);
      setLoading(false);
    }

    loadReport().catch((error) => {
      console.error(error);
      setLoading(false);
    });
  }, [selectedFixture]);

  const severityBreakdown = useMemo(() => {
    if (!report) {
      return { critical: 0, high: 0, medium: 0, low: 0 };
    }

    return report.findings.reduce(
      (accumulator, finding) => {
        accumulator[finding.severity] += 1;
        return accumulator;
      },
      { critical: 0, high: 0, medium: 0, low: 0 }
    );
  }, [report]);

  const leadFinding = report?.findings[0];

  return (
    <div className="app-shell">
      <div className="ambient ambient--one" />
      <div className="ambient ambient--two" />
      <main className="page">
        <section className="hero">
          <div className="hero__left card">
            <div className="eyebrow">May 8, 2026 threat map</div>
            <h1>CI/CD Supply Chain Guardian</h1>
            <p className="lede">
              A technical control plane for the most complex active problem in the GitHub and coding world:
              compromised GitHub Actions, stolen publish credentials, mutable release surfaces, and poisoned package propagation.
            </p>
            <div className="hero__chips">
              <span>GitHub Actions</span>
              <span>npm / PyPI / GHCR</span>
              <span>Trusted publishing</span>
              <span>Blast-radius scoring</span>
            </div>
          </div>
          <div className="hero__right card">
            <div className="eyebrow">Current thesis</div>
            <div className="hero__score">
              <span>{report?.risk_score ?? "--"}</span>
              <small>{report?.risk_posture?.toUpperCase() ?? "LOADING"}</small>
            </div>
            <p className="muted">{research?.thesis}</p>
          </div>
        </section>

        <section className="toolbar card">
          <div>
            <div className="eyebrow">Fixture selector</div>
            <h2>Scan strategy lanes</h2>
          </div>
          <label className="fixture-picker">
            <span>Fixture</span>
            <select value={selectedFixture} onChange={(event) => setSelectedFixture(event.target.value)}>
              {fixtures.map((fixture) => (
                <option key={fixture.id} value={fixture.id}>
                  {fixture.name}
                </option>
              ))}
            </select>
          </label>
        </section>

        <section className="metrics-grid">
          <MetricCard
            label="Critical findings"
            value={severityBreakdown.critical}
            detail="Compromise paths with direct repo or release impact."
            icon={<ShieldAlert size={24} />}
          />
          <MetricCard
            label="Mutable dependencies"
            value={report?.metrics.mutable_action_refs ?? 0}
            detail="Actions or containers not pinned to immutable digests."
            icon={<GitBranch size={24} />}
          />
          <MetricCard
            label="Publish flows"
            value={report?.metrics.publish_flows ?? 0}
            detail="Release jobs that deserve OIDC and provenance hardening."
            icon={<Zap size={24} />}
          />
          <MetricCard
            label="Secret refs"
            value={report?.metrics.secret_references ?? 0}
            detail="Credential-bearing references reachable from CI execution."
            icon={<Fingerprint size={24} />}
          />
        </section>

        <section className="insight-grid">
          <article className="card">
            <div className="eyebrow">Lead finding</div>
            <h2>{leadFinding?.title ?? "Loading report"}</h2>
            <p className="muted">{leadFinding?.summary ?? "Analyzing fixture risk paths..."}</p>
            {leadFinding ? (
              <div className={`severity severity--${leadFinding.severity}`}>{leadFinding.severity.toUpperCase()}</div>
            ) : null}
            <p className="detail-block">{leadFinding?.remediation}</p>
          </article>

          <article className="card">
            <div className="eyebrow">Why this matters now</div>
            <ul className="bullet-list">
              {research?.why_now.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </article>
        </section>

        <section className="card">
          <div className="eyebrow">Attack paths</div>
          <div className="attack-paths">
            {(report?.attack_paths ?? []).map((path) => (
              <article key={path} className="attack-path">
                <Binary size={18} />
                <p>{path}</p>
              </article>
            ))}
          </div>
        </section>

        <section className="bottom-grid">
          <article className="card">
            <div className="eyebrow">Research sources</div>
            <div className="sources">
              {(research?.sources ?? []).map((source) => (
                <a key={source.url} className="source-card" href={source.url} target="_blank" rel="noreferrer">
                  <strong>{source.title}</strong>
                  <span>{source.published}</span>
                  <p>{source.signal}</p>
                </a>
              ))}
            </div>
          </article>

          <article className="card">
            <div className="eyebrow">Findings board</div>
            <div className="findings-board">
              {(report?.findings ?? []).slice(0, 8).map((finding) => (
                <div key={`${finding.rule_id}-${finding.file}`} className="finding-row">
                  <div className={`severity severity--${finding.severity}`}>{finding.rule_id}</div>
                  <div>
                    <strong>{finding.title}</strong>
                    <p>{finding.file}</p>
                  </div>
                  <AlertTriangle size={16} />
                </div>
              ))}
            </div>
          </article>
        </section>

        <section className="footer-grid">
          <article className="card compact-card">
            <div className="eyebrow">Workflow surface</div>
            <h3>{report?.metrics.workflow_files ?? 0}</h3>
            <p>Workflow files inspected from the selected fixture.</p>
          </article>
          <article className="card compact-card">
            <div className="eyebrow">Package surface</div>
            <h3>{report?.metrics.package_files ?? 0}</h3>
            <p>Install and build surfaces checked for hook and provenance risk.</p>
          </article>
          <article className="card compact-card">
            <div className="eyebrow">Control state</div>
            <h3>{loading ? "Refreshing" : "Stable"}</h3>
            <p>{report?.summary ?? "Waiting for scan data."}</p>
          </article>
          <article className="card compact-card">
            <div className="eyebrow">Recommended direction</div>
            <h3>{report?.risk_posture === "critical" ? "Firebreak now" : "Preserve posture"}</h3>
            <p>
              {report?.risk_posture === "critical"
                ? "Pin actions, remove static publish tokens, and isolate untrusted execution paths."
                : "Continue using SHA pinning, OIDC, and narrow permissions as the default operating mode."}
            </p>
          </article>
        </section>
      </main>
    </div>
  );
}

