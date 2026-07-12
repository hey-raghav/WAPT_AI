#!/usr/bin/env python3
"""
WAPT-AI Web UI — Flask backend
Run: python web_ui.py
Open: http://localhost:5000
"""

import sys
import json
import threading
import uuid
import os
from pathlib import Path
from datetime import datetime
from flask import Flask, render_template_string, request, jsonify, send_file
sys.path.insert(0, str(Path(__file__).parent))

from core.scanner_engine import ScannerEngine
from core.report_generator import ReportGenerator
from ai_providers.ollama_provider import OllamaProvider
from ai_providers.claude_provider import ClaudeProvider
from utils.logger import setup_logger

app = Flask(__name__)
logger = setup_logger()

CLAUDE_SETTINGS_PATH = Path("/home/kali/.claude/settings.json")


def _load_claude_config() -> dict:
    try:
        with open(CLAUDE_SETTINGS_PATH) as f:
            settings = json.load(f)
        env = settings.get("env", {})
        return {
            "api_key": env.get("ANTHROPIC_API_KEY", ""),
            "base_url": env.get("ANTHROPIC_BASE_URL", ""),
            "model": env.get("ANTHROPIC_MODEL", "claude-sonnet-4-5-20250514"),
        }
    except Exception:
        return {"api_key": "", "base_url": "", "model": "claude-sonnet-4-5-20250514"}
from sentinel.dashboard import sentinel_bp
app.register_blueprint(sentinel_bp)

# In-memory job store  {job_id: {status, log, results, config}}
JOBS: dict = {}
JOBS_LOCK = threading.Lock()

Path("reports").mkdir(exist_ok=True)


# ── Scan worker ───────────────────────────────────────────────────────────────

def _run_scan(job_id: str, config: dict):
    def log(msg: str):
        with JOBS_LOCK:
            JOBS[job_id]['log'].append(msg)

    try:
        with JOBS_LOCK:
            JOBS[job_id]['status'] = 'running'

        log(f"[{datetime.now().strftime('%H:%M:%S')}] WAPT-AI scan started")
        log(f"[{datetime.now().strftime('%H:%M:%S')}] Target: {config['target_url']}")
        log(f"[{datetime.now().strftime('%H:%M:%S')}] Mode: {'No-AI' if config['no_ai'] else 'AI-assisted'} / {'Full' if config['full_scan'] else 'Quick' if config['quick_scan'] else 'Standard'}")

        # Build scan config
        all_checks = [
            "sql_injection", "xss", "command_injection", "ssrf", "xxe",
            "path_traversal", "lfi", "rfi", "ssti", "csrf", "open_redirect",
            "cors_misconfiguration", "security_headers", "crlf_injection",
            "host_header_injection", "ldap_injection", "xml_injection",
            "insecure_deserialization", "authentication_bypass",
            "information_disclosure", "sensitive_data_exposure",
            "jwt_vulnerabilities", "broken_authentication",
        ]
        quick_checks = [
            "sql_injection", "xss", "command_injection", "security_headers",
            "csrf", "open_redirect", "information_disclosure",
            "sensitive_data_exposure", "cors_misconfiguration",
        ]
        enabled = all_checks if config['full_scan'] else quick_checks if config['quick_scan'] else all_checks

        scan_config = {
            "scanner": {
                "depth":          config.get('depth', 2),
                "threads":        config.get('threads', 5),
                "proxy":          config.get('proxy') or None,
                "custom_headers": config.get('custom_headers', {}),
                "cookies":        config.get('cookies', {}),
            },
            "vulnerability_scanner": {
                "enabled_checks":  enabled,
                "use_ai_payloads": not config['no_ai'],
                "payload_generation": {"use_ai": not config['no_ai']},
            },
            "ollama": {
                "base_url":    config.get('ollama_url', 'http://localhost:11434'),
                "model":       config.get('model', 'llama3.2:3b'),
                "temperature": 0.3,
                "timeout":     config.get('ollama_timeout', 300),
                "max_tokens":  200,
                "retries":     1,
            },
        }

        # AI provider
        ai_provider = None
        if not config['no_ai']:
            provider_choice = config.get('ai_provider', 'claude')
            if provider_choice == 'claude':
                try:
                    claude_cfg = _load_claude_config()
                    model_override = config.get('claude_model', '')
                    claude_model = model_override or claude_cfg['model']
                    log(f"[{datetime.now().strftime('%H:%M:%S')}] Connecting to Claude ({claude_model})...")
                    claude_config = {
                        "api_key": claude_cfg['api_key'],
                        "model": claude_model,
                    }
                    if claude_cfg['base_url']:
                        claude_config["base_url"] = claude_cfg['base_url']
                    ai_provider = ClaudeProvider(claude_config)
                    log(f"[{datetime.now().strftime('%H:%M:%S')}] Claude connected OK")
                except Exception as e:
                    log(f"[{datetime.now().strftime('%H:%M:%S')}] Claude unavailable: {e} — using built-in payloads")
            else:
                try:
                    log(f"[{datetime.now().strftime('%H:%M:%S')}] Connecting to Ollama ({config.get('model','llama3.2:3b')})...")
                    ai_provider = OllamaProvider(scan_config['ollama'])
                    log(f"[{datetime.now().strftime('%H:%M:%S')}] Ollama connected OK")
                except Exception as e:
                    log(f"[{datetime.now().strftime('%H:%M:%S')}] Ollama unavailable: {e} — using built-in payloads")

        # Monkey-patch console.print to capture logs
        import rich.console as _rc
        _orig_print = _rc.Console.print
        def _capture_print(self_c, *args, **kwargs):
            text = ' '.join(str(a) for a in args)
            # strip rich markup
            import re
            text = re.sub(r'\[/?[^\]]+\]', '', text).strip()
            if text:
                log(f"[{datetime.now().strftime('%H:%M:%S')}] {text}")
            _orig_print(self_c, *args, **kwargs)
        _rc.Console.print = _capture_print

        scanner = ScannerEngine(
            target_url=config['target_url'],
            config=scan_config,
            ai_provider=ai_provider,
        )

        results = scanner.scan(
            enable_recon=config.get('recon', False),
            full_scan=config.get('full_scan', False),
            quick_scan=config.get('quick_scan', False),
        )

        _rc.Console.print = _orig_print

        # Generate reports
        report_gen = ReportGenerator({})
        ts     = datetime.now().strftime('%Y%m%d_%H%M%S')
        domain = config['target_url'].replace('https://','').replace('http://','').split('/')[0].replace(':','_')
        base   = f"reports/wapt_{domain}_{ts}"

        report_gen.generate(results, base + '.html', fmt='html')
        report_gen.generate(results, base + '.json', fmt='json')
        report_gen.generate(results, base + '.txt',  fmt='txt')

        results['report_html'] = base + '.html'
        results['report_json'] = base + '.json'
        results['report_txt']  = base + '.txt'

        sev = results.get('severity_summary', {})
        log(f"[{datetime.now().strftime('%H:%M:%S')}] Scan complete — {len(results.get('vulnerabilities',[]))} findings")
        log(f"[{datetime.now().strftime('%H:%M:%S')}] Critical:{sev.get('critical',0)} High:{sev.get('high',0)} Medium:{sev.get('medium',0)} Low:{sev.get('low',0)}")
        log(f"[{datetime.now().strftime('%H:%M:%S')}] Reports saved: {base}.[html/json/txt]")

        with JOBS_LOCK:
            JOBS[job_id]['status']  = 'done'
            JOBS[job_id]['results'] = results

    except Exception as e:
        log(f"[ERROR] {e}")
        with JOBS_LOCK:
            JOBS[job_id]['status'] = 'error'
            JOBS[job_id]['error']  = str(e)


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template_string(HTML)

@app.route('/api/scan', methods=['POST'])
def start_scan():
    data = request.json or {}
    url  = data.get('url', '').strip()
    if not url:
        return jsonify(error="URL is required"), 400
    if not url.startswith(('http://', 'https://')):
        return jsonify(error="URL must start with http:// or https://"), 400

    # Parse headers
    custom_headers = {}
    for line in data.get('headers', '').splitlines():
        if ':' in line:
            k, v = line.split(':', 1)
            custom_headers[k.strip()] = v.strip()

    # Parse cookies
    cookies = {}
    for part in data.get('cookies', '').split(';'):
        if '=' in part:
            k, v = part.strip().split('=', 1)
            cookies[k.strip()] = v.strip()

    config = {
        'target_url':      url,
        'depth':           int(data.get('depth', 2)),
        'threads':         int(data.get('threads', 5)),
        'proxy':           data.get('proxy', ''),
        'custom_headers':  custom_headers,
        'cookies':         cookies,
        'recon':           bool(data.get('recon', False)),
        'full_scan':       data.get('scan_mode') == 'full',
        'quick_scan':      data.get('scan_mode') == 'quick',
        'no_ai':           bool(data.get('no_ai', True)),
        'ai_provider':     data.get('ai_provider', 'claude'),
        'claude_model':    data.get('claude_model', ''),
        'model':           data.get('model', 'llama3.2:3b'),
        'ollama_url':      data.get('ollama_url', 'http://localhost:11434'),
        'ollama_timeout':  int(data.get('ollama_timeout', 300)),
    }

    job_id = str(uuid.uuid4())[:8]
    with JOBS_LOCK:
        JOBS[job_id] = {'status': 'queued', 'log': [], 'results': None, 'config': config}

    t = threading.Thread(target=_run_scan, args=(job_id, config), daemon=True)
    t.start()

    return jsonify(job_id=job_id)

@app.route('/api/job/<job_id>')
def job_status(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return jsonify(error="Job not found"), 404

    resp = {
        'status':  job['status'],
        'log':     job['log'],
        'error':   job.get('error', ''),
    }
    if job['results']:
        r = job['results']
        resp['summary'] = {
            'total':    len(r.get('vulnerabilities', [])),
            'critical': r.get('severity_summary', {}).get('critical', 0),
            'high':     r.get('severity_summary', {}).get('high', 0),
            'medium':   r.get('severity_summary', {}).get('medium', 0),
            'low':      r.get('severity_summary', {}).get('low', 0),
            'urls':     r.get('urls_crawled', 0),
            'duration': r.get('duration', ''),
            'report_html': r.get('report_html', ''),
            'report_json': r.get('report_json', ''),
            'report_txt':  r.get('report_txt', ''),
        }
        resp['vulnerabilities'] = r.get('vulnerabilities', [])
    return jsonify(resp)

@app.route('/api/stop/<job_id>', methods=['POST'])
def stop_job(job_id):
    # Sets a flag — actual stop happens via KeyboardInterrupt simulation
    with JOBS_LOCK:
        if job_id in JOBS:
            JOBS[job_id]['status'] = 'stopping'
    return jsonify(ok=True)

@app.route('/download/<path:filename>')
def download(filename):
    p = Path(filename)
    if not p.exists() or not str(p).startswith('reports/'):
        return "Not found", 404
    return send_file(p, as_attachment=True)

@app.route('/api/reports')
def list_reports():
    files = sorted(Path('reports').glob('wapt_*'), key=os.path.getmtime, reverse=True)
    return jsonify([str(f) for f in files[:30]])


# ── HTML (single file, no external deps except Google Fonts) ─────────────────

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WAPT-AI</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root {
  --red:     #ff3b30;
  --red-dim: #ffe5e3;
  --red-glow:#ff3b3022;
  --bg:      #f2f2f7;
  --surface: #ffffff;
  --card:    #ffffff;
  --border:  #d1d1d6;
  --text:    #1c1c1e;
  --muted:   #8e8e93;
  --green:   #34c759;
  --orange:  #ff9500;
  --yellow:  #ff9f0a;
  --mono:    'JetBrains Mono', monospace;
  --sans:    'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
}
*, *::before, *::after { margin:0; padding:0; box-sizing:border-box; }

body {
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 14px;
  min-height: 100vh;
  overflow-x: hidden;
}

/* ── Header ── */
header {
  position: relative; z-index:10;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  padding: 0 32px;
  display: flex; align-items: center; justify-content: space-between;
  height: 56px;
  box-shadow: 0 1px 3px rgba(0,0,0,0.04);
}
.logo {
  font-family: var(--sans);
  font-size: 20px;
  font-weight: 700;
  color: var(--red);
  letter-spacing: 1px;
}
.logo span { color: var(--text); }
.header-right {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--muted);
  letter-spacing: 0.5px;
}
.status-dot {
  display:inline-block; width:7px; height:7px; border-radius:50%;
  background: var(--green); margin-right:6px;
}

/* ── Layout ── */
.layout {
  position: relative; z-index:1;
  display: grid;
  grid-template-columns: 380px 1fr;
  gap: 0;
  height: calc(100vh - 56px);
}

/* ── Left panel ── */
.panel-left {
  background: var(--surface);
  border-right: 1px solid var(--border);
  overflow-y: auto;
  padding: 20px;
  display: flex; flex-direction: column; gap: 18px;
}

.section-label {
  font-family: var(--sans);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 1.5px;
  color: var(--muted);
  text-transform: uppercase;
  margin-bottom: 8px;
  display: flex; align-items: center; gap: 8px;
}
.section-label::after {
  content:'';
  flex:1; height:1px; background: var(--border);
}

.input-group { display:flex; flex-direction:column; gap:5px; }
label {
  font-size: 12px;
  font-weight: 500;
  color: var(--muted);
  letter-spacing: 0.5px;
}
input, select, textarea {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text);
  font-family: var(--sans);
  font-size: 13px;
  padding: 10px 12px;
  width: 100%;
  outline: none;
  transition: border-color 0.2s, box-shadow 0.2s;
}
input:focus, select:focus, textarea:focus {
  border-color: var(--red);
  box-shadow: 0 0 0 3px var(--red-glow);
}
input::placeholder, textarea::placeholder { color: var(--muted); }
select option { background: var(--surface); }
textarea { resize: vertical; min-height: 60px; }

/* Target URL - big */
#url {
  font-size: 14px;
  padding: 12px 14px;
  font-family: var(--mono);
}

/* Mode chips */
.chips {
  display: flex; gap: 8px; flex-wrap: wrap;
}
.chip {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 16px;
  font-family: var(--sans);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s;
  color: var(--muted);
  user-select: none;
}
.chip:hover { border-color: var(--red); color: var(--text); }
.chip.active {
  background: var(--red-dim);
  border-color: var(--red);
  color: var(--red);
  font-weight: 600;
}

/* Toggle */
.toggle-row {
  display:flex; align-items:center; justify-content:space-between;
  padding: 8px 0;
  border-bottom: 1px solid var(--bg);
}
.toggle-row:last-child { border-bottom: none; }
.toggle-label { font-size:13px; font-weight:500; color: var(--text); }
.toggle-sub { font-size:11px; color: var(--muted); }
.toggle {
  position:relative; width:40px; height:22px; cursor:pointer;
}
.toggle input { opacity:0; width:0; height:0; }
.slider {
  position:absolute; inset:0;
  background: var(--border); border-radius:11px;
  transition: background 0.2s;
}
.slider::before {
  content:'';
  position:absolute; width:16px; height:16px;
  left:3px; top:3px;
  background:#fff; border-radius:50%;
  transition: transform 0.2s;
  box-shadow: 0 1px 3px rgba(0,0,0,0.15);
}
.toggle input:checked + .slider { background: var(--green); }
.toggle input:checked + .slider::before { transform: translateX(18px); }

/* Range */
.range-row {
  display:flex; align-items:center; gap:12px;
}
input[type=range] {
  flex:1; padding:0; height:4px;
  -webkit-appearance:none; background: var(--border); border-radius:2px;
  border:none; box-shadow:none;
}
input[type=range]::-webkit-slider-thumb {
  -webkit-appearance:none; width:16px; height:16px;
  border-radius:50%; background:var(--red);
  box-shadow: 0 1px 4px rgba(255,59,48,0.3); cursor:pointer;
}
.range-val {
  font-family:var(--mono); font-size:13px; color:var(--red); font-weight:600;
  min-width:24px; text-align:right;
}

/* Scan button */
.btn-scan {
  background: var(--red);
  color: #fff;
  border: none;
  border-radius: 10px;
  padding: 14px;
  font-family: var(--sans);
  font-size: 14px;
  font-weight: 600;
  letter-spacing: 1px;
  cursor: pointer;
  width: 100%;
  transition: all 0.15s;
  text-transform: uppercase;
}
.btn-scan:hover { background: #e6342b; box-shadow: 0 4px 12px rgba(255,59,48,0.25); }
.btn-scan:active { transform: scale(0.98); }
.btn-scan:disabled { background: #ccc; cursor: not-allowed; opacity:0.6; }

.btn-stop {
  background: transparent;
  color: var(--red);
  border: 1px solid var(--red);
  border-radius: 10px;
  padding: 10px;
  font-family: var(--sans);
  font-size: 12px;
  font-weight: 600;
  letter-spacing:1px;
  cursor: pointer;
  width: 100%;
  transition: all 0.15s;
  display: none;
}
.btn-stop:hover { background: var(--red-dim); }

/* ── Right panel ── */
.panel-right {
  display:flex; flex-direction:column; overflow:hidden;
}

/* Tabs */
.tabs {
  display:flex;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  flex-shrink:0;
}
.tab {
  padding: 14px 24px;
  font-family: var(--sans);
  font-size: 13px;
  font-weight: 500;
  color: var(--muted);
  cursor: pointer;
  border-bottom: 2px solid transparent;
  transition: all 0.15s;
  user-select:none;
}
.tab:hover { color: var(--text); }
.tab.active { color: var(--red); border-bottom-color: var(--red); font-weight:600; }

.tab-content { flex:1; overflow:hidden; display:none; }
.tab-content.active { display:flex; flex-direction:column; }

/* Terminal log */
#terminal {
  flex:1; overflow-y:auto;
  background: #1e1e2e;
  padding: 20px 24px;
  font-family: var(--mono);
  font-size: 12px;
  line-height: 1.8;
  border-radius: 0;
}
.log-line { color: #a0a0b0; }
.log-line.info { color: #e0e0e8; }
.log-line.good { color: #34c759; }
.log-line.warn { color: #ff9f0a; }
.log-line.err  { color: #ff3b30; }
.cursor {
  display:inline-block; width:8px; height:14px;
  background:var(--red); animation: blink 1s infinite; vertical-align:middle;
}
@keyframes blink { 0%,49%{opacity:1} 50%,100%{opacity:0} }

/* Stats bar */
.stats-bar {
  display:grid; grid-template-columns:repeat(5,1fr);
  border-top: 1px solid var(--border);
  background: var(--surface);
  flex-shrink:0;
}
.stat-cell {
  text-align:center; padding:14px 8px;
  border-right: 1px solid var(--border);
}
.stat-cell:last-child { border-right:none; }
.stat-num {
  font-family:var(--sans); font-size:22px; font-weight:700; line-height:1;
}
.stat-lbl {
  font-size:10px; font-weight:500; letter-spacing:0.5px; color:var(--muted);
  text-transform:uppercase; margin-top:4px;
}
.num-total   { color:#007aff; }
.num-critical{ color:var(--red); }
.num-high    { color:var(--orange); }
.num-medium  { color:var(--yellow); }
.num-low     { color:var(--green); }

/* Findings */
#findings-panel {
  flex:1; overflow-y:auto; padding:20px 24px;
  background: var(--bg);
}
.finding-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius:10px; margin-bottom:10px; overflow:hidden;
  box-shadow: 0 1px 3px rgba(0,0,0,0.04);
}
.finding-card.critical { border-left:4px solid var(--red); }
.finding-card.high     { border-left:4px solid var(--orange); }
.finding-card.medium   { border-left:4px solid var(--yellow); }
.finding-card.low      { border-left:4px solid var(--green); }

.finding-header {
  display:flex; align-items:center; gap:10px;
  padding:12px 16px;
  cursor:pointer; user-select:none;
  border-bottom: 1px solid var(--bg);
}
.finding-header:hover { background: var(--bg); }
.sev-badge {
  font-family:var(--sans); font-size:10px; font-weight:700;
  padding:3px 8px; border-radius:6px; letter-spacing:0.5px;
}
.sev-badge.critical { background:var(--red); color:#fff; }
.sev-badge.high     { background:var(--orange); color:#fff; }
.sev-badge.medium   { background:var(--yellow); color:#fff; }
.sev-badge.low      { background:var(--green); color:#fff; }
.finding-title { font-size:14px; font-weight:600; flex:1; }
.chevron { color:var(--muted); transition:transform 0.2s; font-size:12px; }
.chevron.open { transform:rotate(90deg); }

.finding-body { padding:14px 16px; display:none; }
.finding-body.open { display:block; }
.detail-row { display:flex; gap:12px; margin-bottom:8px; font-size:13px; }
.detail-key {
  color:var(--muted); font-family:var(--sans); font-size:11px; font-weight:600;
  text-transform:uppercase; letter-spacing:0.5px;
  min-width:90px; padding-top:2px;
}
.detail-val { color:var(--text); word-break:break-all; flex:1; }
.detail-val code {
  font-family:var(--mono); font-size:12px;
  background:var(--red-dim); color:var(--red);
  padding:2px 6px; border-radius:4px;
}
.detail-val.payload code { color:#b45309; background:#fef3c7; }
.detail-val.fix { color:#15803d; }

/* Reports */
#reports-panel {
  flex:1; overflow-y:auto; padding:24px;
  background: var(--bg);
}
.report-item {
  display:flex; align-items:center; justify-content:space-between;
  background:var(--card); border:1px solid var(--border);
  border-radius:10px; padding:12px 16px; margin-bottom:8px;
  box-shadow: 0 1px 3px rgba(0,0,0,0.04);
}
.report-name { font-family:var(--mono); font-size:13px; color:var(--text); }
.report-ext  { font-size:11px; color:var(--muted); margin-top:2px; }
.dl-btn {
  background:var(--bg); border:1px solid var(--border);
  color:var(--text); border-radius:6px; padding:6px 14px;
  font-family:var(--sans); font-size:12px; font-weight:500; cursor:pointer;
  transition:all 0.15s;
}
.dl-btn:hover { border-color:var(--red); color:var(--red); background:var(--red-dim); }

.empty-state {
  text-align:center; color:var(--muted);
  font-size:14px;
  padding:60px 20px;
}
.empty-state div { font-size:32px; margin-bottom:12px; opacity:0.3; }

/* Progress bar */
.prog-bar {
  height:3px; background:var(--border); flex-shrink:0;
}
.prog-fill {
  height:100%; background:var(--red);
  width:0%; transition:width 0.5s;
}
.prog-fill.indeterminate {
  width:30%; animation:slide 1.5s infinite ease-in-out;
}
@keyframes slide {
  0%  { margin-left:-30%; }
  100%{ margin-left:100%; }
}

/* Scrollbar */
::-webkit-scrollbar { width:6px; height:6px; }
::-webkit-scrollbar-track { background:transparent; }
::-webkit-scrollbar-thumb { background:var(--border); border-radius:3px; }
::-webkit-scrollbar-thumb:hover { background:var(--muted); }

/* Warning banner */
.warn-banner {
  background: var(--red-dim);
  border-bottom:1px solid var(--border);
  padding:6px 40px;
  font-size:12px;
  font-weight:500;
  color:var(--red);
  text-align:center;
  position:relative; z-index:10;
}
</style>
</head>
<body>

<header>
  <div class="logo">WAPT<span>-</span>AI</div>
  <div style="display:flex;gap:4px">
    <a href="/" style="font-family:var(--sans);font-size:13px;font-weight:600;color:var(--red);text-decoration:none;padding:8px 16px;border-radius:8px;background:var(--red-dim)">Scanner</a>
    <a href="/sentinel" style="font-family:var(--sans);font-size:13px;font-weight:500;color:var(--muted);text-decoration:none;padding:8px 16px;border-radius:8px;transition:all 0.15s">Sentinel</a>
  </div>
  <div class="header-right">
    <span class="status-dot"></span>WEB APPLICATION PENETRATION TESTING v1.0
  </div>
</header>
<div class="warn-banner">⚠ FOR AUTHORIZED TARGETS ONLY — UNAUTHORIZED USE IS ILLEGAL ⚠</div>

<div class="layout">

  <!-- ── LEFT PANEL ── -->
  <div class="panel-left">

    <!-- Target -->
    <div>
      <div class="section-label">TARGET</div>
      <div class="input-group">
        <label>URL</label>
        <input id="url" type="text" placeholder="https://target.com" autocomplete="off" spellcheck="false">
      </div>
    </div>

    <!-- Scan mode -->
    <div>
      <div class="section-label">SCAN MODE</div>
      <div class="chips">
        <div class="chip" data-mode="quick">QUICK</div>
        <div class="chip active" data-mode="full">FULL</div>
        <div class="chip" data-mode="standard">STANDARD</div>
      </div>
    </div>

    <!-- Options -->
    <div>
      <div class="section-label">OPTIONS</div>
      <div class="toggle-row">
        <div>
          <div class="toggle-label">Reconnaissance</div>
          <div class="toggle-sub">DNS + server fingerprint</div>
        </div>
        <label class="toggle"><input type="checkbox" id="opt-recon"><span class="slider"></span></label>
      </div>
      <div class="toggle-row">
        <div>
          <div class="toggle-label">No AI (built-in payloads)</div>
          <div class="toggle-sub">Faster, no Ollama needed</div>
        </div>
        <label class="toggle"><input type="checkbox" id="opt-noai" checked><span class="slider"></span></label>
      </div>
    </div>

    <!-- Depth / Threads -->
    <div>
      <div class="section-label">CRAWLER</div>
      <div class="input-group" style="margin-bottom:12px">
        <label>CRAWL DEPTH</label>
        <div class="range-row">
          <input type="range" id="depth" min="1" max="5" value="2">
          <span class="range-val" id="depth-val">2</span>
        </div>
      </div>
      <div class="input-group">
        <label>THREADS</label>
        <div class="range-row">
          <input type="range" id="threads" min="1" max="20" value="5">
          <span class="range-val" id="threads-val">5</span>
        </div>
      </div>
    </div>

    <!-- Advanced -->
    <div>
      <div class="section-label">ADVANCED</div>
      <div class="input-group" style="margin-bottom:10px">
        <label>PROXY (optional)</label>
        <input id="proxy" type="text" placeholder="http://127.0.0.1:8080">
      </div>
      <div class="input-group" style="margin-bottom:10px">
        <label>CUSTOM HEADERS (one per line)</label>
        <textarea id="headers" placeholder="Authorization: Bearer TOKEN&#10;X-Custom: value"></textarea>
      </div>
      <div class="input-group" style="margin-bottom:10px">
        <label>COOKIES</label>
        <input id="cookies" type="text" placeholder="session=abc123; csrf=xyz">
      </div>
    </div>

    <!-- AI options (hidden when no-ai checked) -->
    <div id="ai-section" style="display:none">
      <div class="section-label">AI PROVIDER</div>
      <div class="input-group" style="margin-bottom:10px">
        <label>PROVIDER</label>
        <select id="ai-provider" onchange="toggleProviderOptions()">
          <option value="claude">Claude (from Claude Code settings)</option>
          <option value="ollama">Ollama (local)</option>
        </select>
      </div>
      <div id="claude-options">
        <div class="input-group" style="margin-bottom:10px">
          <label>MODEL</label>
          <select id="claude-model">
            <option value="">Default (from settings.json)</option>
            <option value="claude-sonnet-4-5-20250514">claude-sonnet-4-5</option>
            <option value="claude-haiku-4-5-20251001">claude-haiku-4-5</option>
            <option value="claude-opus-4-6">claude-opus-4-6</option>
          </select>
        </div>
        <div style="font-size:12px;color:var(--muted);padding:6px 0">
          Reads API key from <span style="font-family:var(--mono);font-size:11px">/home/kali/.claude/settings.json</span>
        </div>
      </div>
      <div id="ollama-options" style="display:none">
        <div class="input-group" style="margin-bottom:10px">
          <label>MODEL</label>
          <input id="model" type="text" value="llama3.2:3b">
        </div>
        <div class="input-group" style="margin-bottom:10px">
          <label>OLLAMA URL</label>
          <input id="ollama-url" type="text" value="http://localhost:11434">
        </div>
        <div class="input-group">
          <label>TIMEOUT (seconds)</label>
          <input id="ollama-timeout" type="number" value="300" min="60" max="3600">
        </div>
      </div>
    </div>

    <!-- Buttons -->
    <div style="margin-top:auto; display:flex; flex-direction:column; gap:8px;">
      <button class="btn-scan" id="btn-scan" onclick="startScan()">[ INITIATE SCAN ]</button>
      <button class="btn-stop" id="btn-stop" onclick="stopScan()">[ STOP & SAVE ]</button>
    </div>

  </div>

  <!-- ── RIGHT PANEL ── -->
  <div class="panel-right">

    <!-- Tabs -->
    <div class="tabs">
      <div class="tab active" onclick="switchTab('terminal',this)">TERMINAL</div>
      <div class="tab" onclick="switchTab('findings',this)">FINDINGS <span id="findings-count" style="color:var(--red);margin-left:4px"></span></div>
      <div class="tab" onclick="switchTab('reports',this)">REPORTS</div>
    </div>

    <!-- Progress bar -->
    <div class="prog-bar"><div class="prog-fill" id="prog-fill"></div></div>

    <!-- Terminal -->
    <div class="tab-content active" id="tab-terminal" style="background:#1e1e2e;">
      <div id="terminal">
        <div class="log-line" style="color:var(--red);margin-bottom:16px;white-space:pre;font-family:var(--mono);font-size:11px;line-height:1.3">
██╗    ██╗ █████╗ ██████╗ ████████╗       █████╗ ██╗
██║    ██║██╔══██╗██╔══██╗╚══██╔══╝      ██╔══██╗██║
██║ █╗ ██║███████║██████╔╝   ██║   █████╗███████║██║
██║███╗██║██╔══██║██╔═══╝    ██║   ╚════╝██╔══██║██║
╚███╔███╔╝██║  ██║██║        ██║         ██║  ██║██║
 ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝        ╚═╝         ╚═╝  ╚═╝╚═╝</div>
        <div class="log-line" style="color:var(--muted)">Web Application Penetration Testing · AI-Powered</div>
        <div class="log-line" style="color:var(--muted);margin-bottom:24px">Configure options on the left, then click [ INITIATE SCAN ]</div>
        <div class="log-line" id="cursor-line"><span class="cursor"></span></div>
      </div>
    </div>

    <!-- Findings -->
    <div class="tab-content" id="tab-findings">
      <div id="findings-panel">
        <div class="empty-state"><div>◎</div>No findings yet. Run a scan to populate results.</div>
      </div>
      <div class="stats-bar" id="stats-bar">
        <div class="stat-cell"><div class="stat-num num-total"   id="s-total">0</div><div class="stat-lbl">Total</div></div>
        <div class="stat-cell"><div class="stat-num num-critical" id="s-crit">0</div><div class="stat-lbl">Critical</div></div>
        <div class="stat-cell"><div class="stat-num num-high"    id="s-high">0</div><div class="stat-lbl">High</div></div>
        <div class="stat-cell"><div class="stat-num num-medium"  id="s-med">0</div><div class="stat-lbl">Medium</div></div>
        <div class="stat-cell"><div class="stat-num num-low"     id="s-low">0</div><div class="stat-lbl">Low</div></div>
      </div>
    </div>

    <!-- Reports -->
    <div class="tab-content" id="tab-reports">
      <div id="reports-panel">
        <div class="empty-state"><div>⬡</div>No reports yet.</div>
      </div>
    </div>

  </div>
</div>

<script>
let currentJobId = null;
let pollTimer    = null;
let logOffset    = 0;

// ── Chip selection ─────────────────────────────────────────────────────────
document.querySelectorAll('.chip').forEach(c => {
  c.addEventListener('click', () => {
    document.querySelectorAll('.chip').forEach(x => x.classList.remove('active'));
    c.classList.add('active');
  });
});

// ── Range inputs ───────────────────────────────────────────────────────────
document.getElementById('depth').addEventListener('input', e => {
  document.getElementById('depth-val').textContent = e.target.value;
});
document.getElementById('threads').addEventListener('input', e => {
  document.getElementById('threads-val').textContent = e.target.value;
});

// ── No-AI toggle shows/hides AI section ───────────────────────────────────
document.getElementById('opt-noai').addEventListener('change', e => {
  document.getElementById('ai-section').style.display = e.target.checked ? 'none' : 'block';
});

// ── Provider toggle ──────────────────────────────────────────────────────
function toggleProviderOptions() {
  const prov = document.getElementById('ai-provider').value;
  document.getElementById('claude-options').style.display = prov === 'claude' ? 'block' : 'none';
  document.getElementById('ollama-options').style.display = prov === 'ollama' ? 'block' : 'none';
}

// ── Tabs ──────────────────────────────────────────────────────────────────
function switchTab(name, el) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
  if (name === 'reports') loadReports();
}

// ── Logging ───────────────────────────────────────────────────────────────
function appendLog(msg, cls='log-line info') {
  const t = document.getElementById('terminal');
  const cursor = document.getElementById('cursor-line');
  const div = document.createElement('div');
  div.className = cls;
  div.textContent = msg;
  t.insertBefore(div, cursor);
  t.scrollTop = t.scrollHeight;
}

function classifyLog(msg) {
  const m = msg.toLowerCase();
  if (m.includes('error') || m.includes('fail')) return 'log-line err';
  if (m.includes('warn') || m.includes('timeout')) return 'log-line warn';
  if (m.includes('complete') || m.includes('done') || m.includes('ok') || m.includes('found') || m.includes('saved')) return 'log-line good';
  return 'log-line info';
}

// ── Start scan ────────────────────────────────────────────────────────────
async function startScan() {
  const url = document.getElementById('url').value.trim();
  if (!url) { alert('Enter a target URL'); return; }

  const mode = document.querySelector('.chip.active')?.dataset.mode || 'full';

  const body = {
    url,
    scan_mode:      mode,
    depth:          parseInt(document.getElementById('depth').value),
    threads:        parseInt(document.getElementById('threads').value),
    recon:          document.getElementById('opt-recon').checked,
    no_ai:          document.getElementById('opt-noai').checked,
    proxy:          document.getElementById('proxy').value.trim(),
    headers:        document.getElementById('headers').value.trim(),
    cookies:        document.getElementById('cookies').value.trim(),
    ai_provider:    document.getElementById('ai-provider').value,
    claude_model:   document.getElementById('claude-model').value.trim(),
    model:          document.getElementById('model').value.trim(),
    ollama_url:     document.getElementById('ollama-url').value.trim(),
    ollama_timeout: parseInt(document.getElementById('ollama-timeout').value),
  };

  // Reset UI
  logOffset = 0;
  document.getElementById('terminal').innerHTML = `
    <div class="log-line" id="cursor-line"><span class="cursor"></span></div>`;
  document.getElementById('findings-panel').innerHTML =
    '<div class="empty-state"><div>◎</div>Scan running...</div>';
  document.getElementById('findings-count').textContent = '';
  ['s-total','s-crit','s-high','s-med','s-low'].forEach(id =>
    document.getElementById(id).textContent = '0');

  document.getElementById('btn-scan').disabled = true;
  document.getElementById('btn-stop').style.display = 'block';
  const prog = document.getElementById('prog-fill');
  prog.className = 'prog-fill indeterminate';

  // Switch to terminal tab
  document.querySelectorAll('.tab')[0].click();

  try {
    const resp = await fetch('/api/scan', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body),
    });
    const data = await resp.json();
    if (data.error) { appendLog('ERROR: ' + data.error, 'log-line err'); resetUI(); return; }
    currentJobId = data.job_id;
    appendLog(`Job started — ID: ${currentJobId}`, 'log-line good');
    pollTimer = setInterval(poll, 1500);
  } catch(e) {
    appendLog('Failed to start scan: ' + e, 'log-line err');
    resetUI();
  }
}

// ── Stop scan ─────────────────────────────────────────────────────────────
async function stopScan() {
  if (!currentJobId) return;
  appendLog('Stopping scan — saving partial results...', 'log-line warn');
  await fetch(`/api/stop/${currentJobId}`, {method:'POST'});
}

// ── Poll ──────────────────────────────────────────────────────────────────
async function poll() {
  if (!currentJobId) return;
  try {
    const resp = await fetch(`/api/job/${currentJobId}`);
    const data = await resp.json();

    // Append new log lines
    const newLines = data.log.slice(logOffset);
    logOffset = data.log.length;
    newLines.forEach(l => appendLog(l, classifyLog(l)));

    // Update stats if we have results
    if (data.summary) {
      const s = data.summary;
      document.getElementById('s-total').textContent = s.total;
      document.getElementById('s-crit').textContent  = s.critical;
      document.getElementById('s-high').textContent  = s.high;
      document.getElementById('s-med').textContent   = s.medium;
      document.getElementById('s-low').textContent   = s.low;
      document.getElementById('findings-count').textContent = s.total || '';
    }

    if (data.vulnerabilities && data.vulnerabilities.length) {
      renderFindings(data.vulnerabilities);
    }

    if (data.status === 'done' || data.status === 'error' || data.status === 'stopping') {
      clearInterval(pollTimer);
      document.getElementById('prog-fill').className = 'prog-fill';
      document.getElementById('prog-fill').style.width = '100%';
      if (data.status === 'done' || data.status === 'stopping') {
        appendLog('All done. Check Findings and Reports tabs.', 'log-line good');
        if (data.summary) {
          appendLog(
            `Duration: ${data.summary.duration} | URLs: ${data.summary.urls}`,
            'log-line info'
          );
        }
      }
      resetUI();
      loadReports();
    }
  } catch(e) {
    appendLog('Poll error: ' + e, 'log-line err');
  }
}

// ── Render findings ───────────────────────────────────────────────────────
function renderFindings(vulns) {
  const panel = document.getElementById('findings-panel');
  if (!vulns.length) {
    panel.innerHTML = '<div class="empty-state"><div>✓</div>No vulnerabilities detected.</div>';
    return;
  }

  const order = {critical:0,high:1,medium:2,low:3};
  vulns = [...vulns].sort((a,b) =>
    (order[a.severity]??4) - (order[b.severity]??4));

  panel.innerHTML = vulns.map((v,i) => {
    const sev = v.severity || 'info';
    const paramRow = v.parameter
      ? `<div class="detail-row"><span class="detail-key">Parameter</span><span class="detail-val"><code>${esc(v.parameter)}</code></span></div>` : '';
    const payloadRow = v.payload
      ? `<div class="detail-row"><span class="detail-key">Payload</span><span class="detail-val payload"><code>${esc(v.payload)}</code></span></div>` : '';
    return `
<div class="finding-card ${sev}">
  <div class="finding-header" onclick="toggleFinding(${i})">
    <span class="sev-badge ${sev}">${sev.toUpperCase()}</span>
    <span class="finding-title">${esc(v.type||'Unknown')}</span>
    <span class="chevron" id="chev-${i}">▶</span>
  </div>
  <div class="finding-body" id="body-${i}">
    <div class="detail-row"><span class="detail-key">URL</span><span class="detail-val"><code>${esc(v.url||'')}</code></span></div>
    ${paramRow}
    ${payloadRow}
    <div class="detail-row"><span class="detail-key">Evidence</span><span class="detail-val">${esc(v.evidence||'')}</span></div>
    <div class="detail-row"><span class="detail-key">Description</span><span class="detail-val">${esc(v.description||'')}</span></div>
    <div class="detail-row"><span class="detail-key">Fix</span><span class="detail-val fix">${esc(v.remediation||'')}</span></div>
  </div>
</div>`;
  }).join('');
}

function toggleFinding(i) {
  const body = document.getElementById('body-'+i);
  const chev = document.getElementById('chev-'+i);
  body.classList.toggle('open');
  chev.classList.toggle('open');
}

function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ── Reports ───────────────────────────────────────────────────────────────
async function loadReports() {
  const panel = document.getElementById('reports-panel');
  try {
    const resp = await fetch('/api/reports');
    const files = await resp.json();
    if (!files.length) {
      panel.innerHTML = '<div class="empty-state"><div>⬡</div>No reports yet.</div>';
      return;
    }
    // Group by base name
    const groups = {};
    files.forEach(f => {
      const base = f.replace(/\.(html|json|txt)$/, '');
      if (!groups[base]) groups[base] = [];
      groups[base].push(f);
    });
    panel.innerHTML = Object.entries(groups).map(([base, fs]) => {
      const name = base.replace('reports/', '');
      const btns = fs.map(f => {
        const ext = f.split('.').pop().toUpperCase();
        return `<a href="/download/${f}" download style="text-decoration:none">
          <button class="dl-btn">↓ ${ext}</button></a>`;
      }).join('');
      return `<div class="report-item">
        <div>
          <div class="report-name">${name}</div>
        </div>
        <div style="display:flex;gap:8px">${btns}</div>
      </div>`;
    }).join('');
  } catch(e) {
    panel.innerHTML = '<div class="empty-state"><div>!</div>Could not load reports.</div>';
  }
}

function resetUI() {
  document.getElementById('btn-scan').disabled = false;
  document.getElementById('btn-stop').style.display = 'none';
  document.getElementById('prog-fill').className = 'prog-fill';
  currentJobId = null;
}

// Initial report load
loadReports();
</script>
</body>
</html>
"""

if __name__ == '__main__':
    print("\n  WAPT-AI Web UI")
    print("  Open: http://localhost:5000\n")
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
