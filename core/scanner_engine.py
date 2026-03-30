"""
WAPT-AI - Scanner Engine
Orchestrates crawling, payload generation, and vulnerability scanning.
Ctrl+C at any point saves partial results and generates reports.
"""

import signal
import threading
from typing import Dict, List, Set
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn

from core.vulnerability_scanner import VulnerabilityScanner
from core.ai_payload_generator import AIPayloadGenerator
from utils.http_client import HTTPClient
from utils.logger import get_logger

console = Console()
logger = get_logger(__name__)


class ScannerEngine:

    def __init__(
        self,
        target_url: str,
        config: Dict,
        ai_provider=None,
        verbose: bool = False,
    ):
        self.target_url  = target_url
        self.config      = config
        self.verbose     = verbose
        scanner_cfg      = config.get('scanner', {})

        self.depth   = scanner_cfg.get('depth', 2)
        self.threads = scanner_cfg.get('threads', 5)

        self.http = HTTPClient(
            proxy=scanner_cfg.get('proxy'),
            custom_headers=scanner_cfg.get('custom_headers', {}),
            cookies=scanner_cfg.get('cookies', {}),
            config=config,
        )

        self.vuln_scanner = VulnerabilityScanner(config=config, http_client=self.http)
        self.payload_gen  = AIPayloadGenerator(ai_provider=ai_provider, config=config)

        self.visited:      Set[str]   = set()
        self.findings:     List[Dict] = []
        self.lock          = threading.Lock()
        self._stop_flag    = threading.Event()   # set on Ctrl+C
        self._interrupted  = False
        self._start_time   = None

    # ── Public ────────────────────────────────────────────────────────────────

    def scan(self, enable_recon=False, full_scan=False, quick_scan=False) -> Dict:
        self._start_time  = datetime.now()
        self._interrupted = False
        self._stop_flag.clear()

        results: Dict = {
            "target":     self.target_url,
            "start_time": self._start_time.isoformat(),
        }

        try:
            # Phase 1 - Recon
            recon_data = {}
            if enable_recon:
                recon_data = self._run_recon()
                results['reconnaissance'] = recon_data

            # Phase 2 - Crawl
            if quick_scan:
                urls = {self.target_url}
                console.print("[dim]Quick mode - scanning main URL only.[/dim]")
            else:
                urls = self._crawl()

            results['urls_crawled']    = len(urls)
            results['discovered_urls'] = list(urls)

            # Phase 3 - Vulnerability scan
            self._scan_all(urls, recon_data)

        except KeyboardInterrupt:
            self._interrupted = True
            self._stop_flag.set()
            console.print("\n\n[bold yellow][ WAPT-AI ] Ctrl+C received — stopping threads...[/bold yellow]")

        # Always compile results, even if interrupted
        end = datetime.now()
        results['vulnerabilities']     = list(self.findings)
        results['severity_summary']    = self._severity_summary()
        results['end_time']            = end.isoformat()
        results['duration']            = str(end - self._start_time)
        results['interrupted']         = self._interrupted
        results['urls_scanned_so_far'] = len(self.visited)

        if self._interrupted:
            console.print(
                f"[yellow]Partial results:[/yellow] "
                f"{len(self.findings)} finding(s) across "
                f"{len(self.visited)} URL(s) scanned before stop.\n"
            )

        return results

    # ── Crawling ─────────────────────────────────────────────────────────────

    def _crawl(self) -> Set[str]:
        console.print("[bold red][[/bold red] WAPT-AI [bold red]][/bold red] [white]Crawling target...[/white]")
        all_urls: Set[str] = {self.target_url}
        queue = [(self.target_url, 0)]

        with Progress(
            SpinnerColumn(style="red"),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as prog:
            task = prog.add_task("[red]Crawling...", total=None)
            while queue:
                if self._stop_flag.is_set():
                    break
                url, depth = queue.pop(0)
                if depth >= self.depth or url in self.visited:
                    continue
                self.visited.add(url)
                new_links = self._fetch_links(url)
                for link in new_links:
                    if link not in all_urls:
                        all_urls.add(link)
                        queue.append((link, depth + 1))
                prog.update(task, description=f"[red]Crawling - {len(all_urls)} URLs found")

        console.print(f"[green]OK[/green] Crawl complete - {len(all_urls)} URL(s)\n")
        return all_urls

    def _fetch_links(self, url: str) -> List[str]:
        try:
            r = self.http.get(url)
            if not r:
                return []
            from html.parser import HTMLParser

            class _LP(HTMLParser):
                def __init__(self):
                    super().__init__()
                    self.links: List[str] = []
                def handle_starttag(self, tag, attrs):
                    d = dict(attrs)
                    if tag == 'a' and 'href' in d:
                        self.links.append(d['href'])

            lp = _LP()
            lp.feed(r.text)

            parsed_target = urlparse(self.target_url)
            results = []
            for raw in lp.links:
                full = urljoin(url, raw)
                if urlparse(full).netloc == parsed_target.netloc:
                    results.append(full)
            return results
        except Exception as e:
            logger.debug(f"Link fetch error {url}: {e}")
            return []

    # ── Vulnerability scanning ────────────────────────────────────────────────

    def _scan_all(self, urls: Set[str], recon_data: Dict):
        console.print("[bold red][[/bold red] WAPT-AI [bold red]][/bold red] [white]Running vulnerability checks...[/white]")

        with Progress(
            SpinnerColumn(style="red"),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(complete_style="red"),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
        ) as prog:
            task = prog.add_task("[red]Scanning...", total=len(urls))

            with ThreadPoolExecutor(max_workers=self.threads) as ex:
                futures = {ex.submit(self._scan_url, u, recon_data): u for u in urls}
                for fut in as_completed(futures):
                    # Check stop flag - cancel remaining futures
                    if self._stop_flag.is_set():
                        for pending in futures:
                            pending.cancel()
                        break
                    try:
                        vulns = fut.result()
                        with self.lock:
                            self.findings.extend(vulns)
                        prog.advance(task)
                        prog.update(
                            task,
                            description=f"[red]Scanning - {len(self.findings)} finding(s) | {len(self.visited)}/{len(urls)} URLs"
                        )
                    except Exception as e:
                        logger.error(f"Scan error: {e}")
                        prog.advance(task)

        if not self._stop_flag.is_set():
            console.print(f"[green]OK[/green] Scanning complete - {len(self.findings)} finding(s)\n")

    def _scan_url(self, url: str, recon_data: Dict) -> List[Dict]:
        # Bail early if stop was requested
        if self._stop_flag.is_set():
            return []
        try:
            r = self.http.get(url)
            from urllib.parse import parse_qs
            params = parse_qs(urlparse(url).query)
            context = {
                "url":     url,
                "params":  ", ".join(params.keys()) or "none",
                "headers": dict(r.headers) if r else {},
                "recon":   recon_data,
            }
            payloads = self.payload_gen.generate(context)
            return self.vuln_scanner.scan(url, payloads, context)
        except Exception as e:
            logger.debug(f"Error scanning {url}: {e}")
            return []

    # ── Recon ─────────────────────────────────────────────────────────────────

    def _run_recon(self) -> Dict:
        console.print("[bold red][[/bold red] WAPT-AI [bold red]][/bold red] [white]Reconnaissance phase...[/white]")
        import socket

        parsed = urlparse(self.target_url)
        domain = parsed.netloc.split(':')[0]
        recon: Dict = {"domain": domain, "dns": {}, "headers": {}}

        try:
            recon['dns']['A'] = [socket.gethostbyname(domain)]
        except Exception:
            pass

        try:
            r = self.http.get(self.target_url)
            if r:
                for h in {"Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "Via", "X-Backend-Server"}:
                    if h in r.headers:
                        recon['headers'][h] = r.headers[h]
        except Exception:
            pass

        console.print(f"[green]OK[/green] Recon complete - domain: {domain}\n")
        return recon

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _severity_summary(self) -> Dict[str, int]:
        s = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            sev = f.get("severity", "info").lower()
            if sev in s:
                s[sev] += 1
        return s
