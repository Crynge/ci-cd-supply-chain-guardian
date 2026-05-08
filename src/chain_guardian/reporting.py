from __future__ import annotations

import json
from pathlib import Path


def render_html_report(report: dict) -> str:
    findings_rows = "".join(
        f"""
        <tr>
          <td>{finding['severity'].upper()}</td>
          <td>{finding['rule_id']}</td>
          <td>{finding['title']}</td>
          <td>{finding['file']}</td>
          <td>{finding['summary']}</td>
        </tr>
        """
        for finding in report["findings"]
    )

    attack_path_items = "".join(f"<li>{path}</li>" for path in report["attack_paths"])
    source_items = "".join(
        f"<li><a href=\"{source['url']}\">{source['title']}</a> — {source['signal']}</li>"
        for source in report["research"]["sources"]
    )

    return f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>{report['repository']['name']} · CI/CD Supply Chain Guardian</title>
    <style>
      :root {{
        --bg: #0b1116;
        --panel: #101922;
        --panel-2: #172330;
        --text: #edf2f7;
        --muted: #97a6b5;
        --accent: #55e7c5;
        --danger: #ff7a7a;
        --warning: #ffbb66;
      }}
      * {{ box-sizing: border-box; }}
      body {{
        margin: 0;
        font-family: "Segoe UI", Arial, sans-serif;
        background:
          radial-gradient(circle at top left, rgba(85, 231, 197, 0.14), transparent 22%),
          radial-gradient(circle at top right, rgba(255, 122, 122, 0.12), transparent 18%),
          var(--bg);
        color: var(--text);
      }}
      .shell {{
        max-width: 1180px;
        margin: 0 auto;
        padding: 56px 24px 72px;
      }}
      .hero {{
        display: grid;
        grid-template-columns: 2fr 1fr;
        gap: 24px;
        margin-bottom: 28px;
      }}
      .panel {{
        background: linear-gradient(180deg, rgba(255,255,255,0.04), rgba(255,255,255,0.01));
        border: 1px solid rgba(255,255,255,0.08);
        border-radius: 26px;
        padding: 24px;
        box-shadow: 0 24px 80px rgba(0,0,0,0.32);
      }}
      h1, h2 {{
        margin: 0 0 10px;
      }}
      .eyebrow {{
        color: var(--accent);
        letter-spacing: 0.18em;
        text-transform: uppercase;
        font-size: 12px;
        margin-bottom: 12px;
      }}
      .score {{
        font-size: 64px;
        font-weight: 700;
        line-height: 1;
      }}
      .risk-pill {{
        display: inline-flex;
        gap: 10px;
        align-items: center;
        margin-top: 14px;
        padding: 10px 14px;
        border-radius: 999px;
        background: rgba(255, 122, 122, 0.1);
        border: 1px solid rgba(255, 122, 122, 0.22);
        color: #ffd4d4;
      }}
      .grid {{
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 16px;
        margin-bottom: 28px;
      }}
      .metric {{
        background: var(--panel);
        border: 1px solid rgba(255,255,255,0.08);
        border-radius: 22px;
        padding: 18px;
      }}
      .metric strong {{
        display: block;
        font-size: 28px;
        margin-top: 8px;
      }}
      table {{
        width: 100%;
        border-collapse: collapse;
      }}
      td, th {{
        text-align: left;
        padding: 14px 12px;
        border-bottom: 1px solid rgba(255,255,255,0.08);
        vertical-align: top;
      }}
      th {{
        color: var(--muted);
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
      }}
      a {{ color: var(--accent); }}
      ul {{
        margin: 0;
        padding-left: 20px;
        color: var(--muted);
        line-height: 1.7;
      }}
      @media (max-width: 980px) {{
        .hero, .grid {{ grid-template-columns: 1fr; }}
      }}
    </style>
  </head>
  <body>
    <main class="shell">
      <section class="hero">
        <article class="panel">
          <div class="eyebrow">Repository Assessment</div>
          <h1>{report['repository']['name']}</h1>
          <p style="color: var(--muted); line-height: 1.7;">{report['summary']}</p>
          <div class="score">{report['risk_score']}</div>
          <div class="risk-pill">Risk posture · {report['risk_posture'].upper()}</div>
        </article>
        <aside class="panel">
          <div class="eyebrow">Current Thesis</div>
          <p style="color: var(--muted); line-height: 1.7;">{report['research']['thesis']}</p>
        </aside>
      </section>
      <section class="grid">
        <article class="metric"><div>Findings</div><strong>{len(report['findings'])}</strong></article>
        <article class="metric"><div>Workflow files</div><strong>{report['metrics']['workflow_files']}</strong></article>
        <article class="metric"><div>Secret refs</div><strong>{report['metrics']['secret_references']}</strong></article>
        <article class="metric"><div>Publish flows</div><strong>{report['metrics']['publish_flows']}</strong></article>
      </section>
      <section class="panel" style="margin-bottom: 24px;">
        <div class="eyebrow">Attack Paths</div>
        <ul>{attack_path_items}</ul>
      </section>
      <section class="panel" style="margin-bottom: 24px;">
        <div class="eyebrow">Findings</div>
        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Rule</th>
              <th>Title</th>
              <th>File</th>
              <th>Why it matters</th>
            </tr>
          </thead>
          <tbody>{findings_rows}</tbody>
        </table>
      </section>
      <section class="panel">
        <div class="eyebrow">Sources</div>
        <ul>{source_items}</ul>
      </section>
    </main>
  </body>
</html>"""


def write_report_bundle(report: dict, output_dir: Path, stem: str) -> dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{stem}.json"
    html_path = output_dir / f"{stem}.html"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return {"json": json_path, "html": html_path}

