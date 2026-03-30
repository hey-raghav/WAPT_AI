"""
WAPT-AI — HTTP Client
Thin wrapper around requests with proxy, header, and cookie support
"""

import requests
from typing import Dict, Optional
from utils.logger import get_logger

logger = get_logger(__name__)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)


class HTTPClient:

    def __init__(
        self,
        proxy: Optional[str] = None,
        custom_headers: Optional[Dict] = None,
        cookies: Optional[Dict] = None,
        config: Optional[Dict] = None,
    ):
        cfg = config or {}
        self.session = requests.Session()
        self.timeout = cfg.get('http', {}).get('timeout', 15)

        self.session.headers.update({
            "User-Agent": DEFAULT_UA,
            **(custom_headers or {}),
        })

        if cookies:
            self.session.cookies.update(cookies)

        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
            # Disable SSL verification when going through proxy (common for Burp)
            self.session.verify = False
            requests.packages.urllib3.disable_warnings()

    def get(self, url: str, **kwargs) -> Optional[requests.Response]:
        try:
            return self.session.get(url, timeout=self.timeout, **kwargs)
        except Exception as e:
            logger.debug(f"GET {url}: {e}")
            return None

    def post(self, url: str, **kwargs) -> Optional[requests.Response]:
        try:
            return self.session.post(url, timeout=self.timeout, **kwargs)
        except Exception as e:
            logger.debug(f"POST {url}: {e}")
            return None
