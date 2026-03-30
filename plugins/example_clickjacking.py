"""
WAPT-AI — Example Plugin: Clickjacking Detector
Drop this file into plugins/ to enable it.
Enable by setting: enabled = True
"""

from typing import Dict, List
from core.plugin_manager import PluginBase


class ClickjackingPlugin(PluginBase):
    name        = "Clickjacking Detector"
    version     = "1.0.0"
    author      = "WAPT-AI"
    description = "Detects missing X-Frame-Options and weak CSP frame-ancestors"
    enabled     = False   # Set to True to activate

    def scan(self, url: str, context: Dict) -> List[Dict]:
        findings = []
        r = self.http.get(url)
        if not r:
            return findings

        xfo = r.headers.get("X-Frame-Options", "")
        csp = r.headers.get("Content-Security-Policy", "")

        if not xfo and "frame-ancestors" not in csp.lower():
            findings.append(self._vuln(
                "Clickjacking", "medium", url,
                "No X-Frame-Options or CSP frame-ancestors directive found.",
                "Page can be embedded in a malicious iframe for UI redressing attacks.",
                "Add 'X-Frame-Options: DENY' or CSP 'frame-ancestors none'.",
            ))
        return findings
