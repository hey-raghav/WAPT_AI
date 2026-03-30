"""
WAPT-AI - Ollama Provider (Fixed)
Non-streaming with long timeout. Logs only warnings, not per-request INFO spam.
If you see Ollama logs, you forgot --no-ai. Use --no-ai for fastest scans.
"""

import requests
import time
from typing import Dict, List
from utils.logger import get_logger

logger = get_logger(__name__)


class OllamaProvider:

    def __init__(self, config: Dict):
        self.base_url    = config.get('base_url', 'http://localhost:11434').rstrip('/')
        self.model       = config.get('model', 'llama3.2:3b')
        self.temperature = config.get('temperature', 0.3)
        self.timeout     = config.get('timeout', 300)
        self.max_tokens  = config.get('max_tokens', 200)
        self.retries     = config.get('retries', 1)
        self._available  = True   # flipped to False after repeated failures
        self._fail_count = 0
        self._MAX_FAILS  = 3      # give up after 3 consecutive failures; use built-ins
        self._verify_connection()

    def _verify_connection(self):
        try:
            r = requests.get(f"{self.base_url}/api/tags", timeout=5)
            r.raise_for_status()
        except requests.exceptions.ConnectionError:
            raise ConnectionError(
                f"Ollama not running at {self.base_url}. "
                "Run: ollama serve   OR use --no-ai flag."
            )
        except Exception as e:
            raise ConnectionError(f"Ollama check failed: {e}")

    def generate(self, prompt: str, system: str = "", **kwargs) -> str:
        """
        Generate response. Silently returns "" and disables itself after
        repeated failures so the scan continues on built-in payloads.
        """
        if not self._available:
            return ""

        full_system = (
            "You are a penetration tester. "
            "Output ONLY raw payloads, one per line. "
            "No numbering, no explanation, no markdown. " + system
        )
        payload = {
            "model":   self.model,
            "prompt":  prompt,
            "system":  full_system,
            "stream":  False,
            "options": {
                "temperature": self.temperature,
                "num_predict": self.max_tokens,
                "num_ctx":     512,
                "top_k":       10,
                "top_p":       0.5,
            },
        }

        for attempt in range(1, self.retries + 2):
            try:
                resp = requests.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                self._fail_count = 0   # reset on success
                return resp.json().get('response', '').strip()

            except requests.exceptions.Timeout:
                logger.warning(
                    f"Ollama timeout after {self.timeout}s "
                    f"(attempt {attempt}/{self.retries+1}). "
                    f"Try --ollama-timeout 600 or just use --no-ai."
                )
            except Exception as e:
                logger.warning(f"Ollama error: {e}")

            if attempt <= self.retries:
                time.sleep(2)

        self._fail_count += 1
        if self._fail_count >= self._MAX_FAILS:
            logger.warning(
                f"Ollama failed {self._MAX_FAILS} times in a row. "
                "Switching to built-in payloads for remainder of scan. "
                "Re-run with --no-ai to avoid this."
            )
            self._available = False

        return ""

    def generate_list(self, prompt: str, limit: int = 8) -> List[str]:
        raw   = self.generate(prompt)
        lines = []
        for line in raw.splitlines():
            line = line.strip().lstrip('-*0123456789.) \t')
            if line and len(line) > 1:
                lines.append(line)
        return lines[:limit]
