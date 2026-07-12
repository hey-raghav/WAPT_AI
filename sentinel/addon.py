"""
WAPT-AI Sentinel — mitmproxy addon.
Captures HTTP traffic and forwards to the Sentinel dashboard for analysis.

This script is loaded by mitmdump:
    mitmdump -p 8082 --set ssl_insecure=true -s sentinel/addon.py
"""

import json
import threading
import urllib.request
from mitmproxy import http, ctx


SKIP_EXTENSIONS = {
    '.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.webp', '.bmp',
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.mp4', '.mp3', '.avi', '.mov', '.webm',
    '.map', '.br', '.gz',
}

SKIP_CONTENT_TYPES = {
    'image/', 'font/', 'audio/', 'video/',
}


class SentinelAddon:
    def __init__(self):
        self.sentinel_url = "http://127.0.0.1:5000"
        self.scope_domains = []

    def load(self, loader):
        loader.add_option("sentinel_url", str, "http://127.0.0.1:5000",
                          "Sentinel dashboard callback URL")
        loader.add_option("sentinel_scope", str, "",
                          "Comma-separated scope domains (includes subdomains)")

    def configure(self, updates):
        self.sentinel_url = ctx.options.sentinel_url
        scope_str = ctx.options.sentinel_scope
        if scope_str:
            self.scope_domains = [d.strip().lower() for d in scope_str.split(',') if d.strip()]
        else:
            self.scope_domains = []

    def response(self, flow: http.HTTPFlow):
        if flow.response is None:
            return

        host = flow.request.host.lower()

        if self.scope_domains and not self._in_scope(host):
            return

        if self._should_skip(flow):
            return

        req_body = ""
        try:
            req_body = flow.request.get_text(strict=False) or ""
        except Exception:
            pass

        res_body = ""
        try:
            res_body = flow.response.get_text(strict=False) or ""
        except Exception:
            pass

        if len(res_body) > 50000:
            res_body = res_body[:50000] + "\n...[TRUNCATED]"
        if len(req_body) > 20000:
            req_body = req_body[:20000] + "\n...[TRUNCATED]"

        data = {
            "request": {
                "method": flow.request.method,
                "url": flow.request.url,
                "host": flow.request.host,
                "port": flow.request.port,
                "path": flow.request.path,
                "headers": dict(flow.request.headers),
                "body": req_body,
                "content_type": flow.request.headers.get("content-type", ""),
            },
            "response": {
                "status_code": flow.response.status_code,
                "reason": flow.response.reason or "",
                "headers": dict(flow.response.headers),
                "body": res_body,
                "content_type": flow.response.headers.get("content-type", ""),
                "content_length": len(flow.response.content) if flow.response.content else 0,
            }
        }

        threading.Thread(target=self._send, args=(data,), daemon=True).start()

    def _send(self, data):
        try:
            payload = json.dumps(data).encode('utf-8')
            req = urllib.request.Request(
                f"{self.sentinel_url}/api/sentinel/ingest",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            urllib.request.urlopen(req, timeout=3)
        except Exception:
            pass

    def _in_scope(self, host):
        for domain in self.scope_domains:
            if host == domain or host.endswith('.' + domain):
                return True
        return False

    def _should_skip(self, flow):
        path = flow.request.path.lower().split('?')[0]
        for ext in SKIP_EXTENSIONS:
            if path.endswith(ext):
                return True

        content_type = (flow.response.headers.get("content-type", "") or "").lower()
        for skip_ct in SKIP_CONTENT_TYPES:
            if content_type.startswith(skip_ct):
                return True

        return False


addons = [SentinelAddon()]
