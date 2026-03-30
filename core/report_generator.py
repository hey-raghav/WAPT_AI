"""
WAPT-AI — Report Generator
Produces HTML, JSON, and TXT reports
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List
from utils.logger import get_logger

logger = get_logger(__name__)


class ReportGenerator:

    def __init__(self, config: Dict):
        self.config = config

    def generate(self, results: Dict, output_path: str, fmt: str = 'html'):
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        if fmt == 'json':
            self._json(results, output_path)
        elif fmt == 'txt':
            self._txt(results, output_path)
        else:
            self._html(results, output_path)

    # ── Formats ───────────────────────────────────────────────────────────────

    def _json(self, results: Dict, path: str):
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, default=str)
        logger.info(f"JSON report: {path}")

    def _txt(self, results: Dict, path: str):
        sev = results.get('severity_summary', {})
        vulns = sorted(
            results.get('vulnerabilities', []),
            key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x.get('severity', 'low'), 4)
        )
        lines = [
            "=" * 70,
            "  WAPT-AI — Web Application Penetration Testing Report",
            "=" * 70,
            f"  Target   : {results.get('target')}",
            f"  Date     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"  Duration : {results.get('duration')}",
            f"  URLs     : {results.get('urls_crawled', 0)}",
            "=" * 70,
            "  SEVERITY SUMMARY",
            f"  Critical : {sev.get('critical', 0)}",
            f"  High     : {sev.get('high', 0)}",
            f"  Medium   : {sev.get('medium', 0)}",
            f"  Low      : {sev.get('low', 0)}",
            "=" * 70,
            f"  FINDINGS ({len(vulns)} total)",
            "=" * 70,
        ]
        for i, v in enumerate(vulns, 1):
            lines += [
                f"\n[{i}] {v.get('type')} — {v.get('severity', '').upper()}",
                f"    URL        : {v.get('url')}",
                f"    Parameter  : {v.get('parameter', 'N/A')}",
                f"    Payload    : {v.get('payload', 'N/A')}",
                f"    Evidence   : {v.get('evidence')}",
                f"    Description: {v.get('description')}",
                f"    Remediation: {v.get('remediation')}",
                "-" * 70,
            ]
        with open(path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        logger.info(f"TXT report: {path}")

    def _html(self, results: Dict, path: str):
        sev = results.get('severity_summary', {})
        vulns = sorted(
            results.get('vulnerabilities', []),
            key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x.get('severity', 'low'), 4)
        )
        recon = results.get('reconnaissance', {})

        def sev_class(s):
            return {'critical': 'crit', 'high': 'high', 'medium': 'med', 'low': 'low'}.get(s, 'info')

        def esc(s):
            return str(s).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')

        vuln_cards = ""
        for v in vulns:
            sc = sev_class(v.get('severity', 'info'))
            param_row = f'<tr><th>Parameter</th><td><code>{esc(v.get("parameter","N/A"))}</code></td></tr>' if v.get('parameter') else ''
            payload_row = f'<tr><th>Payload</th><td><code class="payload">{esc(v.get("payload","N/A"))}</code></td></tr>' if v.get('payload') else ''
            vuln_cards += f"""
<div class="card {sc}">
  <div class="card-header">
    <span class="badge {sc}">{esc(v.get('severity','info')).upper()}</span>
    <h3>{esc(v.get('type','Unknown'))}</h3>
  </div>
  <table>
    <tr><th>URL</th><td><code>{esc(v.get('url',''))}</code></td></tr>
    {param_row}
    {payload_row}
    <tr><th>Evidence</th><td>{esc(v.get('evidence',''))}</td></tr>
    <tr><th>Description</th><td>{esc(v.get('description',''))}</td></tr>
    <tr><th>Remediation</th><td><span class="fix">{esc(v.get('remediation',''))}</span></td></tr>
  </table>
</div>
"""

        recon_section = ""
        if recon:
            rows = ""
            for k, v in recon.items():
                rows += f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>"
            recon_section = f"""
<section>
  <h2>🔎 Reconnaissance Data</h2>
  <div class="card info"><table>{rows}</table></div>
</section>
"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WAPT-AI Report — {esc(results.get('target',''))}</title>
<style>
  :root {{
    --bg: #0a0a0f;
    --surface: #111118;
    --card: #16161f;
    --border: #2a2a3a;
    --text: #e0e0f0;
    --muted: #666680;
    --red: #ff2d55;
    --red-dim: #7a1528;
    --orange: #ff6a00;
    --yellow: #ffd000;
    --green: #00e676;
    --blue: #2979ff;
    --font-mono: 'JetBrains Mono', 'Fira Code', 'Cascadia Code', monospace;
    --font: 'Segoe UI', system-ui, sans-serif;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--font); font-size: 14px; }}

  header {{
    background: linear-gradient(135deg, #0d0d14 0%, #1a0010 100%);
    border-bottom: 2px solid var(--red);
    padding: 32px 40px;
    display: flex; justify-content: space-between; align-items: flex-end;
  }}
  .logo {{ font-family: var(--font-mono); font-size: 28px; font-weight: 700; color: var(--red); letter-spacing: 4px; }}
  .logo span {{ color: var(--text); }}
  .meta {{ text-align: right; color: var(--muted); font-size: 12px; line-height: 1.8; }}
  .meta b {{ color: var(--text); }}

  .stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 16px;
    padding: 24px 40px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }}
  .stat {{
    padding: 16px; border-radius: 6px; text-align: center;
    border: 1px solid var(--border);
  }}
  .stat .num {{ font-size: 36px; font-weight: 700; font-family: var(--font-mono); }}
  .stat .lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); margin-top: 4px; }}
  .stat.crit {{ border-color: var(--red); }} .stat.crit .num {{ color: var(--red); }}
  .stat.high {{ border-color: var(--orange); }} .stat.high .num {{ color: var(--orange); }}
  .stat.med  {{ border-color: var(--yellow); }} .stat.med .num {{ color: var(--yellow); }}
  .stat.low  {{ border-color: var(--green); }} .stat.low .num {{ color: var(--green); }}
  .stat.tot  {{ border-color: var(--blue); }} .stat.tot .num {{ color: var(--blue); }}

  main {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px; }}
  section {{ margin-bottom: 40px; }}
  h2 {{ color: var(--red); font-family: var(--font-mono); font-size: 16px; letter-spacing: 2px;
        text-transform: uppercase; border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 20px; }}

  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px;
           margin-bottom: 16px; overflow: hidden; }}
  .card.crit {{ border-left: 4px solid var(--red); }}
  .card.high  {{ border-left: 4px solid var(--orange); }}
  .card.med   {{ border-left: 4px solid var(--yellow); }}
  .card.low   {{ border-left: 4px solid var(--green); }}
  .card.info  {{ border-left: 4px solid var(--blue); }}

  .card-header {{ display: flex; align-items: center; gap: 12px; padding: 14px 20px;
                  background: rgba(255,255,255,0.02); border-bottom: 1px solid var(--border); }}
  .card-header h3 {{ font-size: 15px; font-weight: 600; }}

  .badge {{ font-family: var(--font-mono); font-size: 10px; font-weight: 700;
            padding: 3px 8px; border-radius: 3px; letter-spacing: 1px; }}
  .badge.crit {{ background: var(--red); color: #fff; }}
  .badge.high {{ background: var(--orange); color: #fff; }}
  .badge.med  {{ background: var(--yellow); color: #000; }}
  .badge.low  {{ background: var(--green); color: #000; }}

  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 10px 20px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 1px;
        width: 120px; font-weight: 600; white-space: nowrap; }}
  td:last-child {{ border-bottom: none; }}
  tr:last-child td {{ border-bottom: none; }}

  code {{ font-family: var(--font-mono); font-size: 12px; background: rgba(255,45,85,0.08);
          color: #ff8aa0; padding: 2px 6px; border-radius: 3px; word-break: break-all; }}
  code.payload {{ color: var(--yellow); background: rgba(255,208,0,0.08); }}
  .fix {{ color: var(--green); }}

  footer {{ text-align: center; padding: 24px; color: var(--muted); font-size: 12px;
            border-top: 1px solid var(--border); }}
  .warning {{ color: var(--red); font-weight: 700; }}

  @media (max-width: 600px) {{ header {{ flex-direction: column; gap: 16px; }} .stats {{ padding: 16px; }} }}
</style>
</head>
<body>
<header>
  <div>
    <div class="logo">WAPT<span>-</span>AI</div>
    <div style="color:var(--muted);font-size:11px;margin-top:4px;letter-spacing:2px;">WEB APPLICATION PENETRATION TESTING</div>
  </div>
  <div class="meta">
    <b>Target</b> {esc(results.get('target',''))}<br>
    <b>Date</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
    <b>Duration</b> {esc(results.get('duration','N/A'))}<br>
    <b>URLs Scanned</b> {results.get('urls_crawled',0)}<br>
    <b>AI Model</b> Ollama / llama3.2:3b
  </div>
</header>

<div class="stats">
  <div class="stat tot"><div class="num">{len(vulns)}</div><div class="lbl">Total Findings</div></div>
  <div class="stat crit"><div class="num">{sev.get('critical',0)}</div><div class="lbl">Critical</div></div>
  <div class="stat high"><div class="num">{sev.get('high',0)}</div><div class="lbl">High</div></div>
  <div class="stat med"><div class="num">{sev.get('medium',0)}</div><div class="lbl">Medium</div></div>
  <div class="stat low"><div class="num">{sev.get('low',0)}</div><div class="lbl">Low</div></div>
</div>

<main>
  {recon_section}

  <section>
    <h2>⚡ Vulnerability Findings</h2>
    {''.join([vuln_cards]) if vulns else '<div class="card info"><div class="card-header"><h3>No vulnerabilities detected.</h3></div></div>'}
  </section>
</main>

<footer>
  <p class="warning">⚠ CONFIDENTIAL — FOR AUTHORISED SECURITY PERSONNEL ONLY ⚠</p>
  <p style="margin-top:8px;">Generated by <b>WAPT-AI</b> · Ollama/llama3.2:3b · {datetime.now().year}</p>
</footer>
</body>
</html>
"""
        with open(path, 'w', encoding='utf-8') as f:
            f.write(html)
        logger.info(f"HTML report: {path}")
