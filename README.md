# WAPT-AI 🔴
### Web Application Penetration Testing · AI-Powered · Ollama/llama3.2:3b

> **For authorised targets only. Unauthorised use is illegal.**

---

## Overview

WAPT-AI is a modular, AI-augmented web application penetration testing framework. It integrates with a locally-running **Ollama** instance (default model: `llama3.2:3b`) to generate intelligent, context-aware attack payloads on top of a comprehensive built-in payload library.

### Feature Set

| Module | Description |
|---|---|
| **AI Payload Generator** | Queries Ollama/llama3.2:3b to craft target-specific payloads |
| **Vulnerability Scanner** | 23 checks across OWASP Top 10 and beyond |
| **Scanner Engine** | Multi-threaded crawler + orchestrator |
| **Report Generator** | HTML (dark theme), JSON, TXT |
| **Plugin Manager** | Drop `.py` plugins into `plugins/` |

---

## Vulnerability Checks

```
sql_injection          Time-based, error-based, union SQLi
xss                    Reflected XSS
command_injection      Time-based & output-based OS injection
path_traversal         Directory traversal
lfi                    Local File Inclusion (+ PHP wrappers)
rfi                    Remote File Inclusion
ssti                   Server-Side Template Injection (Jinja2, Twig, etc.)
xxe                    XML External Entity
ssrf                   Server-Side Request Forgery (stub — needs callback)
csrf                   Missing CSRF tokens on forms
open_redirect          Unvalidated redirect parameters
cors_misconfiguration  Wildcard / reflected CORS
security_headers       Missing X-Frame-Options, CSP, HSTS, etc.
crlf_injection         CRLF / response splitting
host_header_injection  Host header reflected in response
ldap_injection         LDAP query manipulation
xml_injection          XML structure injection
insecure_deserialization  Java / PHP / Python serialisation patterns
authentication_bypass  X-Original-URL, X-Forwarded-For bypasses
information_disclosure Credentials / keys / stack traces in response
sensitive_data_exposure PII, card numbers, SSNs
jwt_vulnerabilities    alg:none, weak HMAC
broken_authentication  Missing Secure/HttpOnly flags, weak session IDs
```

---

## Prerequisites

- Python 3.9+
- [Ollama](https://ollama.com) running locally with `llama3.2:3b` pulled:

```bash
ollama pull llama3.2:3b
ollama serve          # usually auto-started
```

---

## Installation

```bash
git clone <your-repo>
cd wapt-ai
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic scan
python wapt_ai.py -u https://target.com

# Full scan with recon
python wapt_ai.py -u https://target.com --recon --full

# Quick scan, JSON report
python wapt_ai.py -u https://target.com --quick --format json

# Use a different Ollama model
python wapt_ai.py -u https://target.com --model llama3.2:3b

# Through Burp Suite proxy
python wapt_ai.py -u https://target.com --proxy http://127.0.0.1:8080

# Custom auth header + cookie
python wapt_ai.py -u https://target.com \
    --header "Authorization: Bearer eyJ..." \
    --cookie "session=abc123; csrftoken=xyz"

# Disable AI (use built-in payloads only — faster)
python wapt_ai.py -u https://target.com --no-ai

# List all checks
python wapt_ai.py --list-checks
```

### All Flags

| Flag | Default | Description |
|---|---|---|
| `-u / --url` | — | Target URL (required) |
| `-d / --depth` | 2 | Crawler depth |
| `-t / --threads` | 5 | Concurrent scan threads |
| `--recon` | off | Enable recon phase (DNS, server headers) |
| `--full` | off | Run all 23 checks |
| `--quick` | off | Scan main URL only, 9 core checks |
| `--proxy` | — | Proxy URL |
| `--header` | — | Custom header `Key: Value` (repeatable) |
| `--cookie` | — | Cookie string |
| `--format` | html | Report format: `html`, `json`, `txt` |
| `-o / --output` | auto | Output file path |
| `--model` | llama3.2:3b | Ollama model name |
| `--ollama-url` | localhost:11434 | Ollama endpoint |
| `--no-ai` | off | Disable AI payload generation |
| `-v / --verbose` | off | Verbose logging |
| `--list-checks` | — | Print all available checks |

---

## Writing Plugins

Create a `.py` file in `plugins/`:

```python
from core.plugin_manager import PluginBase

class MyPlugin(PluginBase):
    name        = "My Custom Check"
    version     = "1.0.0"
    author      = "Raghav"
    description = "Detects XYZ vulnerability"
    enabled     = True           # Must be True to run

    def scan(self, url: str, context: Dict) -> List[Dict]:
        findings = []
        r = self.http.get(url)
        # ... your logic ...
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
wapt-ai/
├── wapt_ai.py              ← Entry point / CLI
├── requirements.txt
├── core/
│   ├── scanner_engine.py   ← Orchestrator (crawl → scan → report)
│   ├── vulnerability_scanner.py  ← 23 security checks
│   ├── ai_payload_generator.py   ← Ollama + built-in payloads
│   ├── report_generator.py ← HTML / JSON / TXT reports
│   └── plugin_manager.py   ← Plugin loader & runner
├── ai_providers/
│   └── ollama_provider.py  ← Ollama API wrapper
├── utils/
│   ├── http_client.py      ← requests session wrapper
│   └── logger.py
├── plugins/
│   └── example_clickjacking.py   ← Example plugin
└── reports/                ← Generated reports (auto-created)
```

---

## Responsible Use

- Only scan systems you own or have **explicit written permission** to test
- Respect rate limits and scope
- Document findings professionally before reporting

---

*WAPT-AI — built for security researchers, pentesters, and bug bounty hunters*
