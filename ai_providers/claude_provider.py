"""
WAPT-AI - Claude (Anthropic) Provider
Non-streaming implementation using the official Anthropic SDK.
"""

import anthropic
from typing import Dict, List
from utils.logger import get_logger
import os

logger = get_logger(__name__)


class ClaudeProvider:

    def __init__(self, config: Dict):
        self.api_key = config.get('api_key') or os.environ.get('ANTHROPIC_API_KEY')
        self.model = config.get('model', 'claude-haiku-4-5')
        self.temperature = config.get('temperature', 0.3)
        self.max_tokens = config.get('max_tokens', 200)
        self._available = True
        self._fail_count = 0
        self._MAX_FAILS = 3

        if not self.api_key:
            raise ValueError(
                "Anthropic API Key is missing. Pass it via --claude-api-key or the ANTHROPIC_API_KEY environment variable. "
                "Use --no-ai to continue without AI."
            )

        try:
            kwargs = {"api_key": self.api_key}
            base_url = config.get('base_url')
            if base_url:
                kwargs["base_url"] = base_url
            self.client = anthropic.Anthropic(**kwargs)
        except Exception as e:
            raise ConnectionError(f"Failed to initialize Anthropic client: {e}")

    def generate(self, prompt: str, system: str = "", **kwargs) -> str:
        if not self._available:
            return ""

        full_system = (
            "You are a penetration tester. "
            "Output ONLY raw payloads, one per line. "
            "No numbering, no explanation, no markdown. " + system
        )

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                system=full_system,
                messages=[{"role": "user", "content": prompt}],
            )

            self._fail_count = 0

            text = next(
                (b.text for b in response.content if b.type == "text"), ""
            )
            return text.strip()

        except Exception as e:
            self._fail_count += 1
            logger.warning(f"Claude API error (attempt {self._fail_count}/{self._MAX_FAILS}): {e}")

            if self._fail_count >= self._MAX_FAILS:
                logger.warning(
                    f"Claude failed {self._MAX_FAILS} times in a row. "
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
            line = line.replace('`', '')
            if line and len(line) > 1:
                lines.append(line)
        return lines[:limit]
