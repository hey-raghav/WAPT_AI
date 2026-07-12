# WAPT-AI

**Web Application Penetration Testing Framework with AI**

> For authorised targets only. Unauthorised use is illegal.

---

## What It Does

WAPT-AI is a modular penetration testing framework with two interfaces:

- **Scanner** -- CLI and web UI that crawls a target, runs 23 vulnerability checks, and uses AI to generate context-aware attack payloads
- **Sentinel** -- Live traffic interception dashboard that sits between Burp Suite and the target, analyzes every request/response pair for vulnerabilities in real time using Claude

AI providers: **Claude** (Anthropic), **Ollama** (local), **Gemini** (Google).

---

## Features

| Feature | Description |
|---|---|
| 23 Vulnerability Checks | SQL injection, XSS, command injection, SSRF, XXE, SSTI, path traversal, CSRF, CORS, JWT, and more |
| AI Payload Generation | Claude / Ollama / Gemini generate target-specific payloads beyond the built-in library |
| Sentinel Dashboard | Intercept Burp Suite traffic via mitmproxy, analyze request/response pairs live with Claude |
| Scope Filtering | Sentinel captures only in-scope domains + subdomains |
| Critical Findings Tab | Dedicated view for HIGH and CRITICAL severity findings |
| Auto-Analyze & Batch | Sentinel can auto-analyze traffic or queue for batch processing |
| Smart Filtering | Skips static assets, prioritizes API endpoints, auth flows, and data-bearing requests |
| Web UI | Browser-based dashboard for both Scanner and Sentinel |
| Report Generation | HTML, JSON, TXT reports |
| Plugin System | Drop custom check plugins into `plugins/` |

---

## Vulnerability Checks

```
sql_injection            Time-based, error-based, union SQLi
xss                      Reflected XSS
command_injection        Time-based & output-based OS injection
path_traversal           Directory traversal
lfi                      Local File Inclusion (+ PHP wrappers)
rfi                      Remote File Inclusion
ssti                     Server-Side Template Injection (Jinja2, Twig, etc.)
xxe                      XML External Entity
ssrf                     Server-Side Request Forgery
csrf                     Missing CSRF tokens on forms
open_redirect            Unvalidated redirect parameters
cors_misconfiguration    Wildcard / reflected CORS
security_headers         Missing X-Frame-Options, CSP, HSTS, etc.
crlf_injection           CRLF / response splitting
host_header_injection    Host header reflected in response
ldap_injection           LDAP query manipulation
xml_injection            XML structure injection
insecure_deserialization Java / PHP / Python serialisation patterns
authentication_bypass    X-Original-URL, X-Forwarded-For bypasses
information_disclosure   Credentials / keys / stack traces in response
sensitive_data_exposure  PII, card numbers, SSNs
jwt_vulnerabilities      alg:none, weak HMAC
broken_authentication    Missing Secure/HttpOnly flags, weak session IDs
```

---

## Installation

```bash
git clone https://github.com/hey-raghav/WAPT-AI.git
cd WAPT-AI
pip install -r requirements.txt
```

### Requirements

- Python 3.9+
- For Claude: API key in `~/.claude/settings.json` (auto-read by the tool)
- For Ollama: [Ollama](https://ollama.com) running locally (`ollama pull llama3.2:3b`)
- For Gemini: Google Gemini API key
- For Sentinel: [mitmproxy](https://mitmproxy.org/) (`pip install mitmproxy`)

---

## Usage

### Web UI (Scanner + Sentinel)

```bash
python web_ui.py
# Open http://localhost:5000
```

The web UI provides:
- **Scanner tab** -- configure target, scan mode, AI provider (Claude or Ollama), and launch scans with live terminal output
- **Sentinel tab** -- start the interception proxy, set scope domains, view live traffic queue, analyze findings

### CLI Scanner

```bash
# Basic scan
python wapt_ai.py -u https://target.com

# Full scan with recon
python wapt_ai.py -u https://target.com --recon --full

# Quick scan, JSON report
python wapt_ai.py -u https://target.com --quick --format json

# Use Claude as AI provider
python wapt_ai.py -u https://target.com --ai-provider claude --claude-api-key YOUR_KEY

# Use Gemini as AI provider
python wapt_ai.py -u https://target.com --ai-provider gemini --gemini-api-key YOUR_KEY

# Through Burp Suite proxy
python wapt_ai.py -u https://target.com --proxy http://127.0.0.1:8080

# Custom auth header + cookie
python wapt_ai.py -u https://target.com \
    --header "Authorization: Bearer eyJ..." \
    --cookie "session=abc123; csrftoken=xyz"

# Disable AI (built-in payloads only)
python wapt_ai.py -u https://target.com --no-ai

# List all checks
python wapt_ai.py --list-checks
```

### Sentinel (Burp Suite Integration)

1. Start the web UI: `python web_ui.py`
2. Go to the **Sentinel** tab
3. Set your scope domain (e.g. `example.com`) -- subdomains are included automatically
4. Click **Start Proxy** (default port 8082)
5. In Burp Suite: **Settings > Network > Connections > Upstream Proxy Servers** -- add `127.0.0.1:8082` for `*`
6. Browse the target in Burp's browser -- Sentinel captures and analyzes traffic in real time

### CLI Flags

| Flag | Default | Description |
|---|---|---|
| `-u / --url` | -- | Target URL (required) |
| `-d / --depth` | 2 | Crawler depth |
| `-t / --threads` | 5 | Concurrent scan threads |
| `--recon` | off | Enable recon phase |
| `--full` | off | Run all 23 checks |
| `--quick` | off | Quick scan, 9 core checks |
| `--proxy` | -- | Proxy URL |
| `--header` | -- | Custom header (repeatable) |
| `--cookie` | -- | Cookie string |
| `--format` | html | Report format: `html`, `json`, `txt` |
| `-o / --output` | auto | Output file path |
| `--ai-provider` | ollama | AI provider: `ollama`, `gemini`, `claude` |
| `--gemini-api-key` | -- | Gemini API key |
| `--gemini-model` | gemini-2.5-flash | Gemini model |
| `--claude-api-key` | -- | Claude API key (or `ANTHROPIC_API_KEY` env var) |
| `--claude-model` | claude-haiku-4-5 | Claude model |
| `--model` | llama3.2:3b | Ollama model name |
| `--ollama-url` | localhost:11434 | Ollama endpoint |
| `--no-ai` | off | Disable AI payload generation |
| `-v / --verbose` | off | Verbose logging |
| `--list-checks` | -- | Print available checks |

---

## Writing Plugins

Create a `.py` file in `plugins/`:

```python
from core.plugin_manager import PluginBase

class MyPlugin(PluginBase):
    name        = "My Custom Check"
    version     = "1.0.0"
    author      = "You"
    description = "Detects XYZ vulnerability"
    enabled     = True

    def scan(self, url: str, context: Dict) -> List[Dict]:
        findings = []
        r = self.http.get(url)
        if vulnerable:
            findings.append(self._vuln(
                "Vulnerability Type", "high", url,
                "Evidence of the issue",
                "What it means",
                "How to fix it",
            ))
        return findings
```

---

## Project Structure

```
WAPT-AI/
├── wapt_ai.py                  CLI entry point
├── web_ui.py                   Flask web UI (Scanner + Sentinel)
├── requirements.txt
├── core/
│   ├── scanner_engine.py       Orchestrator (crawl > scan > report)
│   ├── vulnerability_scanner.py  23 security checks
│   ├── ai_payload_generator.py   AI + built-in payloads
│   ├── report_generator.py     HTML / JSON / TXT reports
│   └── plugin_manager.py       Plugin loader
├── ai_providers/
│   ├── ollama_provider.py      Ollama API wrapper
│   ├── gemini_provider.py      Gemini API wrapper
│   └── claude_provider.py      Claude (Anthropic) API wrapper
├── sentinel/
│   ├── addon.py                mitmproxy addon (traffic capture)
│   ├── analyzer.py             Claude traffic analyzer
│   ├── manager.py              Proxy + queue + worker orchestration
│   └── dashboard.py            Sentinel web dashboard (Flask Blueprint)
├── utils/
│   ├── http_client.py          Requests session wrapper
│   └── logger.py
├── plugins/
│   └── example_clickjacking.py Example plugin
└── reports/                    Generated reports
```

---

## Responsible Use

- Only scan systems you own or have **explicit written permission** to test
- Respect rate limits and scope
- Document findings professionally before reporting

---

*Built for security researchers, pentesters, and bug bounty hunters.*
