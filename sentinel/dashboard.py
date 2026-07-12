"""
WAPT-AI Sentinel — Dashboard Blueprint.
Flask routes and HTML for the Sentinel live traffic analysis dashboard.
"""

from flask import Blueprint, render_template_string, request, jsonify
from sentinel.manager import get_manager

sentinel_bp = Blueprint('sentinel', __name__)


@sentinel_bp.route('/sentinel')
def sentinel_page():
    return render_template_string(SENTINEL_HTML)


@sentinel_bp.route('/api/sentinel/start', methods=['POST'])
def start_proxy():
    data = request.json or {}
    mgr = get_manager()

    scope_input = data.get('scope_domain', '').strip()
    scope_domains = [d.strip().lower() for d in scope_input.split(',') if d.strip()] if scope_input else []

    result = mgr.start_proxy(
        port=int(data.get('port', 8082)),
        scope_domains=scope_domains,
        include_subdomains=data.get('include_subdomains', True),
        auto_analyze=data.get('auto_analyze', True),
        model=data.get('model', ''),
        worker_count=int(data.get('workers', 2)),
    )
    if 'error' in result:
        return jsonify(result), 400
    return jsonify(result)


@sentinel_bp.route('/api/sentinel/stop', methods=['POST'])
def stop_proxy():
    mgr = get_manager()
    result = mgr.stop_proxy()
    return jsonify(result)


@sentinel_bp.route('/api/sentinel/status')
def proxy_status():
    mgr = get_manager()
    return jsonify(mgr.get_status())


@sentinel_bp.route('/api/sentinel/traffic')
def get_traffic():
    mgr = get_manager()
    since = int(request.args.get('since', 0))
    limit = int(request.args.get('limit', 200))
    items = mgr.get_traffic(since_index=since, limit=limit)
    return jsonify({"items": items, "total": mgr.get_status()["total_traffic"]})


@sentinel_bp.route('/api/sentinel/traffic/<item_id>')
def get_traffic_detail(item_id):
    mgr = get_manager()
    item = mgr.get_traffic_item(item_id)
    if not item:
        return jsonify({"error": "Not found"}), 404
    return jsonify(item)


@sentinel_bp.route('/api/sentinel/analyze/<item_id>', methods=['POST'])
def analyze_item(item_id):
    mgr = get_manager()
    ok = mgr.analyze_item(item_id)
    if not ok:
        return jsonify({"error": "Item not found"}), 404
    return jsonify({"status": "queued"})


@sentinel_bp.route('/api/sentinel/analyze-all', methods=['POST'])
def analyze_all():
    mgr = get_manager()
    count = mgr.analyze_all_pending()
    return jsonify({"queued": count})


@sentinel_bp.route('/api/sentinel/clear', methods=['POST'])
def clear_traffic():
    mgr = get_manager()
    mgr.clear_traffic()
    return jsonify({"status": "cleared"})


@sentinel_bp.route('/api/sentinel/ingest', methods=['POST'])
def ingest_traffic():
    data = request.json
    if not data:
        return jsonify({"error": "No data"}), 400
    mgr = get_manager()
    item_id = mgr.ingest_traffic(data)
    return jsonify({"id": item_id})


@sentinel_bp.route('/api/sentinel/findings')
def get_critical_findings():
    mgr = get_manager()
    findings = mgr.get_critical_findings()
    return jsonify({"findings": findings, "total": len(findings)})


SENTINEL_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WAPT-AI Sentinel</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root {
  --red:#ff3b30; --red-dim:#ffe5e3; --red-glow:#ff3b3022;
  --bg:#f2f2f7; --surface:#ffffff; --card:#ffffff; --border:#d1d1d6;
  --text:#1c1c1e; --muted:#8e8e93;
  --green:#34c759; --orange:#ff9500; --yellow:#ff9f0a; --blue:#007aff; --purple:#af52de;
  --mono:'JetBrains Mono',monospace; --sans:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
}
*,*::before,*::after{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;min-height:100vh;overflow:hidden}

header{position:relative;z-index:10;background:var(--surface);border-bottom:1px solid var(--border);padding:0 30px;display:flex;align-items:center;justify-content:space-between;height:56px;box-shadow:0 1px 3px rgba(0,0,0,0.04)}
.logo{font-family:var(--sans);font-size:20px;font-weight:700;color:var(--red)}
.logo span{color:var(--text);font-size:14px;font-weight:500;margin-left:8px;opacity:0.6}
.nav{display:flex;gap:4px}
.nav a{font-family:var(--sans);font-size:13px;font-weight:500;color:var(--muted);text-decoration:none;padding:8px 16px;border-radius:8px;transition:all 0.15s}
.nav a:hover{color:var(--text);background:var(--bg)}
.nav a.active{color:var(--red);background:var(--red-dim);font-weight:600}

.main{position:relative;z-index:1;height:calc(100vh - 56px);display:flex;flex-direction:column;overflow:hidden}

/* Control bar */
.control-bar{background:var(--surface);border-bottom:1px solid var(--border);padding:12px 24px;display:flex;align-items:center;gap:14px;flex-wrap:wrap;flex-shrink:0}
.control-bar .input-group{display:flex;align-items:center;gap:6px}
.control-bar label{font-size:12px;font-weight:500;color:var(--muted);white-space:nowrap}
.control-bar input[type=text],.control-bar input[type=number],.control-bar select{background:var(--bg);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:var(--sans);font-size:13px;padding:7px 10px;outline:none;transition:border-color 0.2s}
.control-bar input:focus,.control-bar select:focus{border-color:var(--red)}
.control-bar input[type=text]{width:200px}
.control-bar input[type=number]{width:70px}
.ctrl-btn{background:var(--bg);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:var(--sans);font-size:12px;font-weight:500;padding:7px 14px;cursor:pointer;transition:all 0.15s;white-space:nowrap}
.ctrl-btn:hover{border-color:var(--red);color:var(--red);background:var(--red-dim)}
.ctrl-btn.primary{background:var(--red);border-color:var(--red);color:#fff}
.ctrl-btn.primary:hover{background:#e6342b;box-shadow:0 2px 8px rgba(255,59,48,0.2)}
.ctrl-btn.danger{border-color:var(--red);color:var(--red)}
.ctrl-btn.danger:hover{background:var(--red-dim)}
.ctrl-btn:disabled{opacity:0.4;cursor:not-allowed}
.toggle-sm{display:flex;align-items:center;gap:6px;cursor:pointer}
.toggle-sm input{display:none}
.toggle-sm .sw{width:32px;height:18px;background:var(--border);border-radius:9px;position:relative;transition:background 0.2s}
.toggle-sm .sw::after{content:'';position:absolute;width:14px;height:14px;border-radius:50%;background:#fff;top:2px;left:2px;transition:transform 0.2s;box-shadow:0 1px 3px rgba(0,0,0,0.15)}
.toggle-sm input:checked+.sw{background:var(--green)}
.toggle-sm input:checked+.sw::after{transform:translateX(14px)}

/* Status indicator */
.proxy-status{display:flex;align-items:center;gap:8px;font-size:12px;font-weight:500;margin-left:auto}
.status-dot{width:8px;height:8px;border-radius:50%;background:var(--muted)}
.status-dot.online{background:var(--green)}
.status-dot.offline{background:var(--border)}

/* Stats bar */
.stats-bar{background:var(--surface);border-bottom:1px solid var(--border);padding:10px 24px;display:flex;gap:20px;flex-shrink:0}
.stat{font-size:13px;color:var(--muted);display:flex;align-items:center;gap:6px;font-weight:500}
.stat .num{font-weight:700;font-size:15px}
.stat .num.c-total{color:var(--blue)}
.stat .num.c-analyzed{color:var(--purple)}
.stat .num.c-critical{color:var(--red)}
.stat .num.c-high{color:var(--orange)}
.stat .num.c-medium{color:var(--yellow)}
.stat .num.c-low{color:var(--green)}
.stat .num.c-queue{color:var(--muted)}

/* Content area */
.content{flex:1;display:grid;grid-template-columns:1fr 1fr;overflow:hidden}
.content.no-detail{grid-template-columns:1fr}

/* Traffic list */
.traffic-panel{display:flex;flex-direction:column;border-right:1px solid var(--border);overflow:hidden}
.traffic-header{display:flex;align-items:center;justify-content:space-between;padding:10px 16px;border-bottom:1px solid var(--border);flex-shrink:0;background:var(--surface)}
.traffic-header h3{font-size:13px;font-weight:600;letter-spacing:0.5px;color:var(--text)}
.traffic-list{flex:1;overflow-y:auto;font-size:12px;background:var(--bg)}
.traffic-table{width:100%;border-collapse:collapse}
.traffic-table th{position:sticky;top:0;background:var(--surface);padding:8px 10px;text-align:left;font-size:11px;font-weight:600;color:var(--muted);border-bottom:1px solid var(--border);z-index:2;text-transform:uppercase;letter-spacing:0.3px}
.traffic-table td{padding:8px 10px;border-bottom:1px solid var(--bg);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:200px;font-size:13px}
.traffic-table tr{cursor:pointer;transition:background 0.1s;background:var(--surface)}
.traffic-table tr:hover{background:var(--bg)}
.traffic-table tr.selected{background:var(--red-dim);border-left:3px solid var(--red)}
.traffic-table tr.new-item{animation:flash 1s ease-out}
@keyframes flash{0%{background:#dcfce7}100%{background:var(--surface)}}
.method{font-weight:600;font-family:var(--mono);font-size:12px}
.method.get{color:var(--green)}.method.post{color:var(--orange)}.method.put{color:var(--yellow)}.method.delete{color:var(--red)}.method.patch{color:var(--purple)}
.status-code{font-weight:600;font-family:var(--mono);font-size:12px}
.status-code.s2xx{color:var(--green)}.status-code.s3xx{color:var(--blue)}.status-code.s4xx{color:var(--yellow)}.status-code.s5xx{color:var(--red)}
.risk-badge{font-size:11px;padding:2px 8px;border-radius:6px;font-weight:600}
.risk-badge.critical{background:var(--red);color:#fff}
.risk-badge.high{background:var(--orange);color:#fff}
.risk-badge.medium{background:var(--yellow);color:#fff}
.risk-badge.low{background:var(--green);color:#fff}
.risk-badge.none{color:var(--muted);background:var(--bg)}
.risk-badge.pending{color:var(--muted);font-style:italic}
.risk-badge.analyzing{color:var(--blue);animation:pulse 1.5s infinite}
.risk-badge.queued{color:var(--muted)}
.risk-badge.error{color:var(--red);background:var(--red-dim)}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.4}}

/* Detail panel */
.detail-panel{display:flex;flex-direction:column;overflow:hidden;background:var(--bg)}
.detail-panel.hidden{display:none}
.detail-header{display:flex;align-items:center;justify-content:space-between;padding:10px 16px;border-bottom:1px solid var(--border);flex-shrink:0;background:var(--surface)}
.detail-header h3{font-size:13px;font-weight:600;color:var(--text)}
.detail-tabs{display:flex;gap:2px;padding:0 16px;background:var(--surface);border-bottom:1px solid var(--border);flex-shrink:0}
.detail-tab{padding:10px 14px;font-size:13px;font-weight:500;color:var(--muted);cursor:pointer;border-bottom:2px solid transparent;transition:all 0.15s}
.detail-tab:hover{color:var(--text)}
.detail-tab.active{color:var(--red);border-bottom-color:var(--red);font-weight:600}
.detail-body{flex:1;overflow-y:auto;padding:16px}
.detail-section{margin-bottom:20px}
.detail-section h4{font-size:12px;font-weight:600;color:var(--muted);margin-bottom:8px;padding-bottom:4px;border-bottom:1px solid var(--border);text-transform:uppercase;letter-spacing:0.3px}
.http-block{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px;font-family:var(--mono);font-size:12px;line-height:1.6;white-space:pre-wrap;word-break:break-all;max-height:300px;overflow-y:auto;color:var(--text)}

/* Findings in detail */
.finding-item{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px;margin-bottom:8px;box-shadow:0 1px 3px rgba(0,0,0,0.04)}
.finding-item.f-critical{border-left:4px solid var(--red)}
.finding-item.f-high{border-left:4px solid var(--orange)}
.finding-item.f-medium{border-left:4px solid var(--yellow)}
.finding-item.f-low{border-left:4px solid var(--green)}
.finding-item.f-info{border-left:4px solid var(--blue)}
.finding-type{font-size:14px;font-weight:600;margin-bottom:4px}
.finding-sev{font-size:10px;padding:2px 8px;border-radius:6px;font-weight:700;display:inline-block;margin-left:8px}
.finding-desc{font-size:13px;color:var(--text);margin:6px 0;line-height:1.5}
.finding-evidence{font-family:var(--mono);font-size:11px;color:#b45309;background:#fef3c7;padding:6px 8px;border-radius:6px;margin:6px 0;word-break:break-all}
.finding-fix{font-size:12px;color:#15803d;margin-top:6px}

/* Setup instructions */
.setup-banner{background:#eff6ff;border:1px solid #bfdbfe;border-radius:10px;padding:16px 20px;margin:12px 24px;font-size:13px;line-height:1.7}
.setup-banner h4{font-size:12px;font-weight:600;color:var(--blue);margin-bottom:8px;text-transform:uppercase;letter-spacing:0.5px}
.setup-banner ol{padding-left:20px;color:var(--text)}
.setup-banner code{font-family:var(--mono);font-size:12px;background:#dbeafe;color:var(--blue);padding:2px 6px;border-radius:4px}
.setup-banner .dismiss{float:right;cursor:pointer;color:var(--muted);font-size:18px;line-height:1}
.setup-banner .dismiss:hover{color:var(--text)}

/* Empty state */
.empty-state{display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;color:var(--muted);font-size:14px;gap:12px}
.empty-state .icon{font-size:40px;opacity:0.3}

/* Scrollbar */
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
::-webkit-scrollbar-thumb:hover{background:var(--muted)}

/* View tabs (main) */
.view-tab{padding:10px 20px;font-size:13px;font-weight:500;color:var(--muted);cursor:pointer;border-bottom:2px solid transparent;transition:all 0.15s;user-select:none}
.view-tab:hover{color:var(--text)}
.view-tab.active{color:var(--red);border-bottom-color:var(--red);font-weight:600}

/* Critical findings list */
.critical-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 18px;margin-bottom:10px;cursor:pointer;transition:all 0.15s;box-shadow:0 1px 3px rgba(0,0,0,0.04)}
.critical-card:hover{border-color:var(--red);background:var(--red-dim)}
.critical-card.sev-critical{border-left:4px solid var(--red)}
.critical-card.sev-high{border-left:4px solid var(--orange)}
.critical-card .cc-header{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.critical-card .cc-type{font-size:14px;font-weight:600;flex:1}
.critical-card .cc-meta{font-family:var(--mono);font-size:11px;color:var(--muted);margin-bottom:4px}
.critical-card .cc-evidence{font-family:var(--mono);font-size:11px;color:#b45309;background:#fef3c7;padding:5px 8px;border-radius:6px;margin-top:6px;word-break:break-all}
.critical-card .cc-desc{font-size:13px;color:var(--text);line-height:1.5;margin-top:4px}
.critical-card .cc-fix{font-size:12px;color:#15803d;margin-top:6px}
</style>
</head>
<body>

<header>
  <div class="logo">WAPT-AI<span>SENTINEL</span></div>
  <div class="nav">
    <a href="/">SCANNER</a>
    <a href="/sentinel" class="active">SENTINEL</a>
  </div>
</header>

<div class="main">

  <!-- Control Bar -->
  <div class="control-bar">
    <div class="input-group">
      <label>SCOPE:</label>
      <input type="text" id="scope-domain" placeholder="example.com" title="Domain to monitor (includes subdomains)">
    </div>
    <div class="input-group">
      <label>PORT:</label>
      <input type="number" id="proxy-port" value="8082" min="1024" max="65535">
    </div>
    <div class="input-group">
      <label>MODEL:</label>
      <select id="ai-model">
        <option value="">Default (from settings)</option>
        <option value="claude-sonnet-4-5-20250514">claude-sonnet-4-5</option>
        <option value="claude-haiku-4-5-20251001">claude-haiku-4-5</option>
        <option value="claude-opus-4-6">claude-opus-4-6</option>
      </select>
    </div>
    <div class="input-group">
      <label>WORKERS:</label>
      <input type="number" id="worker-count" value="2" min="1" max="5">
    </div>
    <label class="toggle-sm" title="Auto-analyze captured traffic">
      <input type="checkbox" id="auto-analyze" checked>
      <span class="sw"></span>
      <span style="font-size:12px;color:var(--muted);font-weight:500">AUTO</span>
    </label>
    <button class="ctrl-btn primary" id="btn-start" onclick="startProxy()">START</button>
    <button class="ctrl-btn danger" id="btn-stop" onclick="stopProxy()" style="display:none">STOP</button>
    <button class="ctrl-btn" onclick="analyzeAll()" title="Analyze all pending items">ANALYZE ALL</button>
    <button class="ctrl-btn" onclick="clearTraffic()" title="Clear traffic queue">CLEAR</button>

    <div class="proxy-status">
      <span class="status-dot offline" id="status-dot"></span>
      <span id="status-text">OFFLINE</span>
    </div>
  </div>

  <!-- Stats Bar -->
  <div class="stats-bar">
    <div class="stat"><span class="num c-total" id="st-captured">0</span> captured</div>
    <div class="stat"><span class="num c-analyzed" id="st-analyzed">0</span> analyzed</div>
    <div class="stat"><span class="num c-critical" id="st-critical">0</span> critical</div>
    <div class="stat"><span class="num c-high" id="st-high">0</span> high</div>
    <div class="stat"><span class="num c-medium" id="st-medium">0</span> medium</div>
    <div class="stat"><span class="num c-low" id="st-low">0</span> low</div>
    <div class="stat"><span class="num c-queue" id="st-queue">0</span> in queue</div>
  </div>

  <!-- Setup instructions -->
  <div class="setup-banner" id="setup-banner">
    <span class="dismiss" onclick="this.parentElement.style.display='none'">&times;</span>
    <h4>SETUP — BURP SUITE UPSTREAM PROXY</h4>
    <ol>
      <li>Start the proxy using the <code>START</code> button above</li>
      <li>In Burp Suite &rarr; <code>Settings</code> &rarr; <code>Network</code> &rarr; <code>Connections</code></li>
      <li>Under <b>Upstream Proxy Servers</b>, click <code>Add</code></li>
      <li>Set: Destination host: <code>*</code> &nbsp;|&nbsp; Proxy host: <code>127.0.0.1</code> &nbsp;|&nbsp; Proxy port: <code id="setup-port">8082</code></li>
      <li>Click OK. Now browse with Burp's browser — traffic will appear below.</li>
    </ol>
  </div>

  <!-- Main View Tabs -->
  <div class="view-tabs" style="display:flex;gap:2px;padding:0 24px;background:var(--surface);border-bottom:1px solid var(--border);flex-shrink:0">
    <div class="view-tab active" id="vtab-queue" onclick="switchView('queue')">LIVE QUEUE</div>
    <div class="view-tab" id="vtab-critical" onclick="switchView('critical')">CRITICAL FINDINGS <span id="critical-tab-count" style="color:var(--red);font-weight:700"></span></div>
  </div>

  <!-- Content: Traffic + Detail -->
  <div class="content" id="content-area">
    <div class="traffic-panel">
      <div class="traffic-header">
        <h3>LIVE QUEUE</h3>
        <span style="font-family:var(--mono);font-size:11px;color:var(--muted)" id="traffic-count">0 items</span>
      </div>
      <div class="traffic-list" id="traffic-list">
        <table class="traffic-table">
          <thead>
            <tr>
              <th>#</th>
              <th>STATUS</th>
              <th>METHOD</th>
              <th>HOST</th>
              <th>PATH</th>
              <th>CODE</th>
              <th>RISK</th>
            </tr>
          </thead>
          <tbody id="traffic-body">
          </tbody>
        </table>
      </div>
    </div>

    <div class="detail-panel hidden" id="detail-panel">
      <div class="detail-header">
        <h3>DETAIL</h3>
        <button class="ctrl-btn" onclick="closeDetail()" style="padding:4px 10px;font-size:10px">&times; CLOSE</button>
      </div>
      <div class="detail-tabs">
        <div class="detail-tab active" onclick="switchDetailTab('request',this)">REQUEST</div>
        <div class="detail-tab" onclick="switchDetailTab('response',this)">RESPONSE</div>
        <div class="detail-tab" onclick="switchDetailTab('findings',this)">FINDINGS <span id="detail-finding-count"></span></div>
      </div>
      <div class="detail-body" id="detail-body">
      </div>
    </div>
  </div>

  <!-- Critical Findings View (hidden by default) -->
  <div class="content no-detail" id="critical-area" style="display:none">
    <div class="traffic-panel" style="border-right:none">
      <div class="traffic-header">
        <h3>HIGH &amp; CRITICAL FINDINGS</h3>
        <button class="ctrl-btn" onclick="refreshFindings()" style="padding:4px 12px;font-size:10px">REFRESH</button>
      </div>
      <div class="traffic-list" id="critical-list" style="padding:16px">
      </div>
    </div>
  </div>

</div>

<script>
let pollTimer = null;
let trafficItems = [];
let selectedItemId = null;
let isRunning = false;
let lastTrafficCount = 0;
let autoScroll = true;

const $ = id => document.getElementById(id);

// -- Start / Stop proxy
async function startProxy() {
  const scope = $('scope-domain').value.trim();
  if (!scope) { alert('Enter a scope domain (e.g., example.com)'); return; }

  const body = {
    scope_domain: scope,
    port: parseInt($('proxy-port').value),
    include_subdomains: true,
    auto_analyze: $('auto-analyze').checked,
    model: $('ai-model').value,
    workers: parseInt($('worker-count').value),
  };

  $('btn-start').disabled = true;
  try {
    const resp = await fetch('/api/sentinel/start', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body),
    });
    const data = await resp.json();
    if (data.error) {
      alert('Error: ' + data.error);
      $('btn-start').disabled = false;
      return;
    }
    isRunning = true;
    updateUI();
    pollTimer = setInterval(poll, 1000);
  } catch(e) {
    alert('Failed: ' + e);
    $('btn-start').disabled = false;
  }
}

async function stopProxy() {
  await fetch('/api/sentinel/stop', {method: 'POST'});
  isRunning = false;
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  updateUI();
}

async function analyzeAll() {
  const resp = await fetch('/api/sentinel/analyze-all', {method: 'POST'});
  const data = await resp.json();
  if (data.queued > 0) {
    $('traffic-count').textContent = `Queued ${data.queued} items for analysis`;
  }
}

async function clearTraffic() {
  if (!confirm('Clear all captured traffic?')) return;
  await fetch('/api/sentinel/clear', {method: 'POST'});
  trafficItems = [];
  lastTrafficCount = 0;
  $('traffic-body').innerHTML = '';
  $('traffic-count').textContent = '0 items';
  closeDetail();
}

// -- Polling
async function poll() {
  try {
    const [statusResp, trafficResp] = await Promise.all([
      fetch('/api/sentinel/status'),
      fetch(`/api/sentinel/traffic?since=${lastTrafficCount}&limit=100`),
    ]);
    const status = await statusResp.json();
    const traffic = await trafficResp.json();

    // Update status
    isRunning = status.running;
    updateStats(status);

    // Update traffic
    if (traffic.items && traffic.items.length > 0) {
      traffic.items.forEach(item => {
        const existingIdx = trafficItems.findIndex(t => t.id === item.id);
        if (existingIdx >= 0) {
          trafficItems[existingIdx] = item;
        } else {
          trafficItems.push(item);
        }
      });
      lastTrafficCount = status.total_traffic;
      renderTraffic();
    } else if (status.total_traffic !== lastTrafficCount) {
      // Refresh all if counts diverge
      const fullResp = await fetch(`/api/sentinel/traffic?since=0&limit=500`);
      const fullData = await fullResp.json();
      trafficItems = fullData.items || [];
      lastTrafficCount = status.total_traffic;
      renderTraffic();
    }

    // Refresh selected item detail if analysis is in progress
    if (selectedItemId) {
      const sel = trafficItems.find(t => t.id === selectedItemId);
      if (sel && (sel.analysis_status === 'analyzing' || sel.analysis_status === 'queued')) {
        showDetail(selectedItemId);
      }
    }

    updateUI();
  } catch(e) {
    console.error('Poll error:', e);
  }
}

function updateStats(status) {
  const s = status.stats || {};
  $('st-captured').textContent = s.captured || 0;
  $('st-analyzed').textContent = s.analyzed || 0;
  $('st-critical').textContent = s.critical || 0;
  $('st-high').textContent = s.high || 0;
  $('st-medium').textContent = s.medium || 0;
  $('st-low').textContent = s.low || 0;
  $('st-queue').textContent = status.queue_depth || 0;
  $('traffic-count').textContent = `${status.total_traffic || 0} items`;
  const critCount = (s.critical || 0) + (s.high || 0);
  $('critical-tab-count').textContent = critCount > 0 ? `(${critCount})` : '';
}

function updateUI() {
  $('btn-start').style.display = isRunning ? 'none' : 'inline-block';
  $('btn-stop').style.display = isRunning ? 'inline-block' : 'none';
  $('btn-start').disabled = false;
  const dot = $('status-dot');
  const txt = $('status-text');
  if (isRunning) {
    dot.className = 'status-dot online';
    txt.textContent = `ONLINE :${$('proxy-port').value}`;
    txt.style.color = 'var(--green)';
  } else {
    dot.className = 'status-dot offline';
    txt.textContent = 'OFFLINE';
    txt.style.color = 'var(--muted)';
  }
  $('setup-port').textContent = $('proxy-port').value;
}

// -- Render traffic table
function renderTraffic() {
  const tbody = $('traffic-body');
  const listEl = $('traffic-list');
  const atBottom = listEl.scrollHeight - listEl.scrollTop <= listEl.clientHeight + 60;

  tbody.innerHTML = '';
  trafficItems.forEach((item, idx) => {
    const tr = document.createElement('tr');
    if (item.id === selectedItemId) tr.classList.add('selected');
    tr.onclick = () => showDetail(item.id);

    const methodCls = item.method.toLowerCase();
    const statusCls = item.status_code >= 500 ? 's5xx' : item.status_code >= 400 ? 's4xx' : item.status_code >= 300 ? 's3xx' : 's2xx';

    let riskHtml = '';
    if (item.analysis_status === 'done') {
      if (item.finding_count > 0) {
        riskHtml = `<span class="risk-badge ${item.risk_level}">${item.risk_level.toUpperCase()} (${item.finding_count})</span>`;
      } else {
        riskHtml = `<span class="risk-badge none">CLEAN</span>`;
      }
    } else if (item.analysis_status === 'analyzing') {
      riskHtml = '<span class="risk-badge analyzing">ANALYZING...</span>';
    } else if (item.analysis_status === 'queued') {
      riskHtml = '<span class="risk-badge queued">QUEUED</span>';
    } else if (item.analysis_status === 'error') {
      riskHtml = '<span class="risk-badge error">ERROR</span>';
    } else if (item.analysis_status === 'skipped') {
      riskHtml = '<span class="risk-badge none">-</span>';
    } else {
      riskHtml = '<span class="risk-badge pending">PENDING</span>';
    }

    tr.innerHTML = `
      <td style="color:var(--muted)">${idx + 1}</td>
      <td>${riskHtml}</td>
      <td><span class="method ${methodCls}">${item.method}</span></td>
      <td title="${esc(item.host)}">${esc(item.host)}</td>
      <td title="${esc(item.path)}">${esc(truncPath(item.path))}</td>
      <td><span class="status-code ${statusCls}">${item.status_code}</span></td>
      <td style="color:var(--muted);font-size:11px">${item.content_type ? esc(item.content_type.split(';')[0]) : ''}</td>
    `;
    tbody.appendChild(tr);
  });

  if (atBottom) {
    listEl.scrollTop = listEl.scrollHeight;
  }
}

function truncPath(p) {
  return p && p.length > 40 ? p.substring(0, 40) + '...' : p || '/';
}

function esc(s) {
  return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// -- Detail panel
async function showDetail(itemId) {
  selectedItemId = itemId;
  $('detail-panel').classList.remove('hidden');
  $('content-area').classList.remove('no-detail');

  try {
    const resp = await fetch(`/api/sentinel/traffic/${itemId}`);
    const item = await resp.json();
    if (item.error) return;
    renderDetail(item);
  } catch(e) {
    console.error(e);
  }

  // Highlight selected row
  document.querySelectorAll('.traffic-table tr').forEach(tr => tr.classList.remove('selected'));
  const rows = $('traffic-body').children;
  const idx = trafficItems.findIndex(t => t.id === itemId);
  if (idx >= 0 && rows[idx]) rows[idx].classList.add('selected');
}

let currentDetail = null;
let currentDetailTab = 'request';

function renderDetail(item) {
  currentDetail = item;
  switchDetailTab(currentDetailTab, document.querySelector('.detail-tab.active'));
}

function switchDetailTab(tab, el) {
  currentDetailTab = tab;
  document.querySelectorAll('.detail-tab').forEach(t => t.classList.remove('active'));
  if (el) el.classList.add('active');

  if (!currentDetail) return;
  const body = $('detail-body');
  const req = currentDetail.request || {};
  const res = currentDetail.response || {};
  const analysis = currentDetail.analysis || {};

  if (tab === 'request') {
    let headers = '';
    if (req.headers) {
      headers = Object.entries(req.headers).map(([k,v]) => `${esc(k)}: ${esc(v)}`).join('\n');
    }
    body.innerHTML = `
      <div class="detail-section">
        <h4>REQUEST</h4>
        <div class="http-block">${esc(req.method||'')} ${esc(req.url||'')}\n\n${headers}${req.body ? '\n\n' + esc(req.body) : ''}</div>
      </div>
      <div style="margin-top:12px">
        <button class="ctrl-btn" onclick="analyzeItem('${currentDetail.id}')">ANALYZE THIS REQUEST</button>
      </div>
    `;
  } else if (tab === 'response') {
    let headers = '';
    if (res.headers) {
      headers = Object.entries(res.headers).map(([k,v]) => `${esc(k)}: ${esc(v)}`).join('\n');
    }
    const bodyText = res.body || '';
    const truncated = bodyText.length > 5000 ? bodyText.substring(0, 5000) + '\n...[TRUNCATED]' : bodyText;
    body.innerHTML = `
      <div class="detail-section">
        <h4>RESPONSE — HTTP ${res.status_code||'?'} ${esc(res.reason||'')}</h4>
        <div class="http-block">${headers}\n\n${esc(truncated)}</div>
      </div>
    `;
  } else if (tab === 'findings') {
    const findings = analysis.findings || [];
    const count = findings.length;
    $('detail-finding-count').textContent = count > 0 ? `(${count})` : '';

    if (currentDetail.analysis_status === 'analyzing') {
      body.innerHTML = '<div class="empty-state"><div class="icon">&#8987;</div>Analysis in progress...</div>';
      return;
    }
    if (currentDetail.analysis_status === 'queued') {
      body.innerHTML = '<div class="empty-state"><div class="icon">&#8987;</div>Queued for analysis...</div>';
      return;
    }
    if (analysis.error) {
      body.innerHTML = `<div class="empty-state"><div class="icon">!</div>Error: ${esc(analysis.error)}</div>`;
      return;
    }
    if (findings.length === 0) {
      body.innerHTML = `
        <div class="empty-state"><div class="icon">&#10003;</div>
          ${analysis.summary ? esc(analysis.summary) : 'No findings. Click below to analyze.'}
        </div>
        <div style="text-align:center;margin-top:12px">
          <button class="ctrl-btn" onclick="analyzeItem('${currentDetail.id}')">RE-ANALYZE</button>
        </div>`;
      return;
    }

    let html = `<div class="detail-section"><h4>FINDINGS — ${esc(analysis.summary||'')}</h4>`;
    findings.forEach(f => {
      const sev = (f.severity||'info').toLowerCase();
      html += `
        <div class="finding-item f-${sev}">
          <div class="finding-type">${esc(f.type||'Unknown')}
            <span class="finding-sev risk-badge ${sev}">${sev.toUpperCase()}</span>
          </div>
          <div class="finding-desc">${esc(f.description||'')}</div>
          ${f.evidence ? `<div class="finding-evidence">${esc(f.evidence)}</div>` : ''}
          ${f.recommendation ? `<div class="finding-fix">Fix: ${esc(f.recommendation)}</div>` : ''}
        </div>`;
    });
    html += `</div>
      <div style="margin-top:12px">
        <button class="ctrl-btn" onclick="analyzeItem('${currentDetail.id}')">RE-ANALYZE</button>
      </div>`;
    body.innerHTML = html;
  }
}

function closeDetail() {
  selectedItemId = null;
  $('detail-panel').classList.add('hidden');
  $('content-area').classList.add('no-detail');
  document.querySelectorAll('.traffic-table tr').forEach(tr => tr.classList.remove('selected'));
}

async function analyzeItem(id) {
  await fetch(`/api/sentinel/analyze/${id}`, {method: 'POST'});
  // Refresh will happen on next poll
  const sel = trafficItems.find(t => t.id === id);
  if (sel) sel.analysis_status = 'queued';
  renderTraffic();
}

// -- Init: check current status
async function init() {
  try {
    const resp = await fetch('/api/sentinel/status');
    const status = await resp.json();
    isRunning = status.running;
    if (isRunning) {
      pollTimer = setInterval(poll, 1000);
      updateStats(status);
    }
    updateUI();
  } catch(e) {}

  // Update setup port on input change
  $('proxy-port').addEventListener('input', () => {
    $('setup-port').textContent = $('proxy-port').value;
  });
}

// -- View switching (Live Queue / Critical Findings)
let currentView = 'queue';

function switchView(view) {
  currentView = view;
  document.querySelectorAll('.view-tab').forEach(t => t.classList.remove('active'));
  $(`vtab-${view}`).classList.add('active');

  if (view === 'queue') {
    $('content-area').style.display = 'grid';
    $('critical-area').style.display = 'none';
  } else {
    $('content-area').style.display = 'none';
    $('critical-area').style.display = 'grid';
    refreshFindings();
  }
}

// -- Critical findings
async function refreshFindings() {
  const panel = $('critical-list');
  panel.innerHTML = '<div class="empty-state"><div class="icon">&#8987;</div>Loading findings...</div>';

  try {
    const resp = await fetch('/api/sentinel/findings');
    const data = await resp.json();
    const findings = data.findings || [];

    $('critical-tab-count').textContent = findings.length > 0 ? `(${findings.length})` : '';

    if (findings.length === 0) {
      panel.innerHTML = '<div class="empty-state"><div class="icon">&#10003;</div>No high or critical findings yet.</div>';
      return;
    }

    panel.innerHTML = findings.map((f, i) => {
      const sev = f.finding.severity || 'high';
      return `
        <div class="critical-card sev-${sev}" onclick="jumpToItem('${f.id}')">
          <div class="cc-header">
            <span class="risk-badge ${sev}">${sev.toUpperCase()}</span>
            <span class="cc-type">${esc(f.finding.type || 'Unknown')}</span>
          </div>
          <div class="cc-meta">${esc(f.method)} ${esc(f.url)} &mdash; ${esc(f.host)}</div>
          <div class="cc-desc">${esc(f.finding.description || '')}</div>
          ${f.finding.evidence ? `<div class="cc-evidence">${esc(f.finding.evidence)}</div>` : ''}
          ${f.finding.recommendation ? `<div class="cc-fix">Fix: ${esc(f.finding.recommendation)}</div>` : ''}
        </div>`;
    }).join('');
  } catch(e) {
    panel.innerHTML = `<div class="empty-state"><div class="icon">!</div>Failed to load: ${e}</div>`;
  }
}

function jumpToItem(itemId) {
  switchView('queue');
  showDetail(itemId);
}

init();
</script>
</body>
</html>
"""
