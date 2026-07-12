"""
WAPT-AI Sentinel — Claude AI Traffic Analyzer.
Analyzes intercepted HTTP request/response pairs for security misconfigurations
and weaknesses as part of an authorized defensive security review.
"""

import json
import re
import anthropic
from typing import Dict, Optional
from utils.logger import get_logger

logger = get_logger(__name__)

SYSTEM_PROMPT = """You are a defensive security engineer reviewing HTTP traffic from an authorized security audit. Your role is to identify security misconfigurations, missing protections, and potential weaknesses in the web application's responses.

Review the HTTP exchange and report:
1. Missing or misconfigured security response headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
2. Sensitive information exposed in responses (internal paths, version numbers, debug info, stack traces, API keys, tokens)
3. Insecure cookie attributes (missing Secure, HttpOnly, SameSite flags)
4. Overly permissive CORS configurations
5. Authentication weaknesses (weak session identifiers, credential exposure in URLs)
6. Missing input validation indicators (reflected user input without encoding)
7. Insecure transport (HTTP instead of HTTPS)
8. Verbose error messages revealing implementation details
9. Excessive data in API responses beyond what the client needs
10. Missing rate-limiting or anti-automation headers

Respond ONLY in valid JSON (no markdown, no code fences):
{
  "findings": [
    {
      "type": "Issue Name",
      "severity": "critical|high|medium|low|info",
      "evidence": "exact data from the traffic",
      "description": "what the issue is and why it matters for defense",
      "recommendation": "specific hardening steps"
    }
  ],
  "risk_level": "none|low|medium|high|critical",
  "summary": "one-line assessment"
}

Severity guide:
- critical: authentication bypass, remote code execution indicators, exposed credentials with access
- high: sensitive data exposure, reflected input without encoding, broken access controls
- medium: missing important security headers (HSTS, CSP), session issues, information disclosure
- low: minor info leaks, missing optional headers, verbose errors
- info: observations worth noting but not actionable vulnerabilities

If no issues: {"findings": [], "risk_level": "none", "summary": "No security issues detected."}
Only report findings with concrete evidence from the traffic. Do not speculate."""


FALLBACK_PROMPT = """Review this HTTP traffic for security configuration issues. Focus only on:
1. Missing security headers in the response
2. Sensitive data visible in the response
3. Cookie security flags

Respond in JSON: {"findings": [{"type": "...", "severity": "...", "evidence": "...", "description": "...", "recommendation": "..."}], "risk_level": "none|low|medium|high|critical", "summary": "..."}
If no issues: {"findings": [], "risk_level": "none", "summary": "No issues found."}"""


class SentinelAnalyzer:

    def __init__(self, api_key: str, base_url: Optional[str] = None, model: str = "claude-sonnet-4-5-20250514"):
        self.model = model
        kwargs = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        self.client = anthropic.Anthropic(**kwargs)
        self._fail_count = 0
        self._block_count = 0

    def analyze(self, traffic: Dict) -> Dict:
        req = traffic.get("request", {})
        res = traffic.get("response", {})

        prompt = self._build_prompt(req, res)

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=2000,
                temperature=0.1,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )

            text = next((b.text for b in response.content if b.type == "text"), "")
            self._fail_count = 0
            self._block_count = 0
            return self._parse_response(text)

        except anthropic.BadRequestError as e:
            if "content-blocked" in str(e):
                return self._retry_with_fallback(req, res)
            self._fail_count += 1
            logger.warning(f"Sentinel analysis error (#{self._fail_count}): {e}")
            return self._error_result(str(e))

        except Exception as e:
            error_str = str(e)
            if "content-blocked" in error_str:
                return self._retry_with_fallback(req, res)
            self._fail_count += 1
            logger.warning(f"Sentinel analysis error (#{self._fail_count}): {e}")
            return self._error_result(error_str)

    def _retry_with_fallback(self, req: Dict, res: Dict) -> Dict:
        self._block_count += 1
        prompt = self._build_sanitized_prompt(req, res)

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=1500,
                temperature=0.1,
                system=FALLBACK_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )
            text = next((b.text for b in response.content if b.type == "text"), "")
            return self._parse_response(text)

        except Exception:
            return {
                "findings": [],
                "risk_level": "skipped",
                "summary": "Content filter blocked analysis — request contains sensitive patterns.",
            }

    def _build_prompt(self, req: Dict, res: Dict) -> str:
        lines = ["## HTTP Exchange for Security Review\n"]

        lines.append("### Client Request")
        lines.append(f"Method: {req.get('method', '?')}")
        lines.append(f"URL: {req.get('url', '?')}")
        lines.append("")

        headers = req.get("headers", {})
        for k, v in headers.items():
            if k.lower() in ('host', 'content-type', 'authorization', 'cookie',
                             'origin', 'referer', 'x-forwarded-for', 'x-requested-with',
                             'accept', 'user-agent'):
                v_sanitized = self._sanitize_value(v)
                lines.append(f"{k}: {v_sanitized}")

        body = req.get("body", "")
        if body:
            body = self._sanitize_body(body, 2000)
            lines.append(f"\nRequest Body:\n{body}")

        lines.append("\n### Server Response")
        lines.append(f"Status: {res.get('status_code', '?')} {res.get('reason', '')}")
        lines.append("")

        res_headers = res.get("headers", {})
        for k, v in res_headers.items():
            lines.append(f"{k}: {v}")

        res_body = res.get("body", "")
        if res_body:
            res_body = self._sanitize_body(res_body, 3000)
            lines.append(f"\nResponse Body:\n{res_body}")

        return "\n".join(lines)

    def _build_sanitized_prompt(self, req: Dict, res: Dict) -> str:
        """Minimal prompt for retry after content block — headers only, no bodies."""
        lines = [
            f"Method: {req.get('method', '?')}",
            f"URL: {req.get('url', '?')}",
            f"Status: {res.get('status_code', '?')}",
            "",
            "Response Headers:",
        ]
        res_headers = res.get("headers", {})
        for k, v in res_headers.items():
            lines.append(f"{k}: {v}")

        cookie_header = req.get("headers", {}).get("cookie", req.get("headers", {}).get("Cookie", ""))
        if cookie_header:
            lines.append(f"\nRequest Cookie: {cookie_header[:200]}")

        return "\n".join(lines)

    def _sanitize_value(self, value: str) -> str:
        if len(value) > 500:
            value = value[:500] + "...[truncated]"
        return value

    def _sanitize_body(self, body: str, max_len: int) -> str:
        body = re.sub(r'<script[^>]*>.*?</script>', '[SCRIPT REMOVED]', body, flags=re.DOTALL | re.IGNORECASE)
        body = re.sub(r'(password|passwd|secret|token|key)\s*[:=]\s*["\']?[^"\'&\s]{20,}', r'\1=[REDACTED]', body, flags=re.IGNORECASE)
        if len(body) > max_len:
            body = body[:max_len] + "\n...[truncated]"
        return body

    def _parse_response(self, text: str) -> Dict:
        text = text.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[-1]
            if text.endswith("```"):
                text = text[:-3]
            text = text.strip()

        try:
            result = json.loads(text)
            if "findings" not in result:
                result["findings"] = []
            if "risk_level" not in result:
                result["risk_level"] = "none"
            if "summary" not in result:
                result["summary"] = ""
            return result
        except json.JSONDecodeError:
            return {
                "findings": [],
                "risk_level": "error",
                "summary": "Failed to parse AI response",
                "raw_response": text[:500],
            }

    def _error_result(self, error: str) -> Dict:
        return {
            "findings": [],
            "risk_level": "error",
            "summary": f"Analysis error: {error[:100]}",
            "error": error,
        }
