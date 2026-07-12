"""
WAPT-AI - Gemini API Provider
Non-streaming implementation utilizing the official `google-genai` SDK.
"""

from google import genai
from google.genai import types
from typing import Dict, List
from utils.logger import get_logger
import os

logger = get_logger(__name__)


class GeminiProvider:

    def __init__(self, config: Dict):
        # Allow passing the API key strictly via CLI/config or environment fallback
        self.api_key = config.get('api_key') or os.environ.get('GEMINI_API_KEY')
        self.model = config.get('model', 'gemini-2.5-flash')
        self.temperature = config.get('temperature', 0.3)
        self.max_tokens = config.get('max_tokens', 200)
        self._available = True
        self._fail_count = 0
        self._MAX_FAILS = 3
        
        if not self.api_key:
            raise ValueError(
                "Gemini API Key is missing. Pass it via --gemini-api-key or the GEMINI_API_KEY environment variable. "
                "Use --no-ai to continue without AI."
            )

        try:
            self.client = genai.Client(api_key=self.api_key)
            self._verify_connection()
        except Exception as e:
            raise ConnectionError(f"Failed to initialize Gemini Client: {e}")

    def _verify_connection(self):
        """Simplistic connection verify: check if client initializes properly.
        Because checking models requires list access which may incur calls.
        We assume client creation validates API key format, true auth occurs on first query.
        """
        pass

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

        try:
            response = self.client.models.generate_content(
                model=self.model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=full_system,
                    temperature=self.temperature,
                    max_output_tokens=self.max_tokens,
                ),
            )
            
            self._fail_count = 0  # reset on success
            
            # The SDK response object holds `text` property
            return response.text.strip() if response.text else ""

        except Exception as e:
            self._fail_count += 1
            logger.warning(f"Gemini API error (attempt {self._fail_count}/{self._MAX_FAILS}): {e}")

            if self._fail_count >= self._MAX_FAILS:
                logger.warning(
                    f"Gemini failed {self._MAX_FAILS} times in a row. "
                    "Switching to built-in payloads for remainder of scan. "
                    "Re-run with --no-ai to avoid this."
                )
                self._available = False

            return ""

    def generate_list(self, prompt: str, limit: int = 8) -> List[str]:
        raw = self.generate(prompt)
        lines = []
        for line in raw.splitlines():
            line = line.strip().lstrip('-*0123456789.) \t')
            # remove inline markdown backticks sometimes returned by models explicitly instructed not to use markdown
            line = line.replace('`', '')
            if line and len(line) > 1:
                lines.append(line)
        return lines[:limit]
