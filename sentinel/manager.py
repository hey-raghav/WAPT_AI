"""
WAPT-AI Sentinel — Manager.
Orchestrates the mitmproxy subprocess, traffic queue, and analysis workers.
"""

import json
import shutil
import signal
import subprocess
import threading
import queue
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime

from sentinel.analyzer import SentinelAnalyzer
from utils.logger import get_logger

logger = get_logger(__name__)

CLAUDE_SETTINGS_PATH = Path("/home/kali/.claude/settings.json")


def _load_claude_config() -> Dict:
    try:
        with open(CLAUDE_SETTINGS_PATH) as f:
            settings = json.load(f)
        env = settings.get("env", {})
        return {
            "api_key": env.get("ANTHROPIC_API_KEY", ""),
            "base_url": env.get("ANTHROPIC_BASE_URL", ""),
            "model": env.get("ANTHROPIC_MODEL", "claude-sonnet-4-5-20250514"),
        }
    except Exception as e:
        logger.error(f"Failed to load Claude settings: {e}")
        return {"api_key": "", "base_url": "", "model": "claude-sonnet-4-5-20250514"}


class SentinelManager:

    def __init__(self):
        self.traffic: List[Dict] = []
        self.traffic_lock = threading.Lock()
        self.proxy_process: Optional[subprocess.Popen] = None
        self.proxy_port = 8082
        self.scope_domains: List[str] = []
        self.include_subdomains = True
        self.auto_analyze = True
        self.model = ""
        self.running = False
        self.analyzer: Optional[SentinelAnalyzer] = None
        self.analysis_queue: queue.Queue = queue.Queue()
        self.workers: List[threading.Thread] = []
        self.worker_count = 2
        self._stop_workers = threading.Event()
        self._stats = {
            "captured": 0,
            "analyzed": 0,
            "findings_total": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "errors": 0,
            "skipped": 0,
        }

    def start_proxy(self, port: int = 8082, scope_domains: List[str] = None,
                    include_subdomains: bool = True, auto_analyze: bool = True,
                    model: str = "", worker_count: int = 2) -> Dict:
        if self.running:
            return {"error": "Proxy is already running"}

        if not shutil.which('mitmdump'):
            return {"error": "mitmproxy is not installed. Run: pip install mitmproxy"}

        self.proxy_port = port
        self.scope_domains = scope_domains or []
        self.include_subdomains = include_subdomains
        self.auto_analyze = auto_analyze
        self.worker_count = worker_count

        claude_cfg = _load_claude_config()
        if not claude_cfg["api_key"]:
            return {"error": "No ANTHROPIC_API_KEY found in /home/kali/.claude/settings.json"}

        self.model = model or claude_cfg["model"]

        try:
            self.analyzer = SentinelAnalyzer(
                api_key=claude_cfg["api_key"],
                base_url=claude_cfg["base_url"] or None,
                model=self.model,
            )
        except Exception as e:
            return {"error": f"Failed to initialize Claude analyzer: {e}"}

        scope_str = ",".join(self.scope_domains) if self.scope_domains else ""

        addon_path = str(Path(__file__).parent / "addon.py")
        cmd = [
            "mitmdump",
            "-p", str(self.proxy_port),
            "--set", "ssl_insecure=true",
            "--set", "flow_detail=0",
            "-s", addon_path,
            "--set", "sentinel_url=http://127.0.0.1:5000",
        ]
        if scope_str:
            cmd.extend(["--set", f"sentinel_scope={scope_str}"])

        try:
            self.proxy_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN),
            )
            time.sleep(1)
            if self.proxy_process.poll() is not None:
                stderr = self.proxy_process.stderr.read().decode()
                return {"error": f"Proxy failed to start: {stderr[:300]}"}
        except Exception as e:
            return {"error": f"Failed to start proxy: {e}"}

        self._stop_workers.clear()
        self.workers = []
        for i in range(self.worker_count):
            t = threading.Thread(target=self._analysis_worker, name=f"sentinel-worker-{i}", daemon=True)
            t.start()
            self.workers.append(t)

        self.running = True
        logger.info(f"Sentinel proxy started on port {self.proxy_port}")
        return {"status": "running", "port": self.proxy_port}

    def stop_proxy(self) -> Dict:
        if not self.running:
            return {"status": "already_stopped"}

        self._stop_workers.set()

        if self.proxy_process:
            try:
                self.proxy_process.terminate()
                self.proxy_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proxy_process.kill()
            except Exception:
                pass
            self.proxy_process = None

        self.running = False
        self.workers = []
        logger.info("Sentinel proxy stopped")
        return {"status": "stopped"}

    def ingest_traffic(self, data: Dict) -> str:
        item_id = str(uuid.uuid4())[:8]
        item = {
            "id": item_id,
            "timestamp": datetime.now().isoformat(),
            "request": data.get("request", {}),
            "response": data.get("response", {}),
            "analysis_status": "pending",
            "analysis": None,
        }

        with self.traffic_lock:
            self.traffic.append(item)
            self._stats["captured"] += 1

        if self.auto_analyze and self._should_analyze(item):
            item["analysis_status"] = "queued"
            self.analysis_queue.put(item)
        elif not self._should_analyze(item):
            item["analysis_status"] = "skipped"
            self._stats["skipped"] += 1

        return item_id

    def analyze_item(self, item_id: str) -> bool:
        with self.traffic_lock:
            item = next((t for t in self.traffic if t["id"] == item_id), None)
        if not item:
            return False
        item["analysis_status"] = "queued"
        self.analysis_queue.put(item)
        return True

    def analyze_all_pending(self) -> int:
        count = 0
        with self.traffic_lock:
            for item in self.traffic:
                if item["analysis_status"] in ("pending", "skipped", "error"):
                    item["analysis_status"] = "queued"
                    self.analysis_queue.put(item)
                    count += 1
        return count

    def get_traffic(self, since_index: int = 0, limit: int = 200) -> List[Dict]:
        with self.traffic_lock:
            items = self.traffic[since_index:since_index + limit]
        return [self._summarize_item(item) for item in items]

    def get_traffic_item(self, item_id: str) -> Optional[Dict]:
        with self.traffic_lock:
            item = next((t for t in self.traffic if t["id"] == item_id), None)
        return item

    def get_status(self) -> Dict:
        return {
            "running": self.running,
            "port": self.proxy_port,
            "scope_domains": self.scope_domains,
            "include_subdomains": self.include_subdomains,
            "auto_analyze": self.auto_analyze,
            "model": self.model,
            "worker_count": self.worker_count,
            "queue_depth": self.analysis_queue.qsize(),
            "stats": dict(self._stats),
            "total_traffic": len(self.traffic),
        }

    def get_critical_findings(self) -> List[Dict]:
        """Return all high and critical findings across all traffic."""
        results = []
        with self.traffic_lock:
            for item in self.traffic:
                if not item.get("analysis") or not item["analysis"].get("findings"):
                    continue
                req = item.get("request", {})
                for finding in item["analysis"]["findings"]:
                    sev = finding.get("severity", "").lower()
                    if sev in ("critical", "high"):
                        results.append({
                            "id": item["id"],
                            "timestamp": item["timestamp"],
                            "method": req.get("method", "?"),
                            "host": req.get("host", "?"),
                            "url": req.get("url", "?"),
                            "path": req.get("path", "?"),
                            "status_code": item.get("response", {}).get("status_code", 0),
                            "finding": finding,
                        })
        results.sort(key=lambda x: (0 if x["finding"]["severity"] == "critical" else 1, x["timestamp"]))
        return results

    def clear_traffic(self):
        with self.traffic_lock:
            self.traffic.clear()
        while not self.analysis_queue.empty():
            try:
                self.analysis_queue.get_nowait()
            except queue.Empty:
                break
        self._stats = {k: 0 for k in self._stats}

    def _analysis_worker(self):
        while not self._stop_workers.is_set():
            try:
                item = self.analysis_queue.get(timeout=1)
            except queue.Empty:
                continue

            if self._stop_workers.is_set():
                break

            item["analysis_status"] = "analyzing"

            if self.analyzer:
                result = self.analyzer.analyze(item)
                item["analysis"] = result
                risk = result.get("risk_level", "none")

                if risk == "error":
                    item["analysis_status"] = "error"
                    self._stats["errors"] += 1
                elif risk == "skipped":
                    item["analysis_status"] = "done"
                    self._stats["analyzed"] += 1
                else:
                    item["analysis_status"] = "done"
                    self._stats["analyzed"] += 1
                    for finding in result.get("findings", []):
                        sev = finding.get("severity", "info").lower()
                        self._stats["findings_total"] += 1
                        if sev in self._stats:
                            self._stats[sev] += 1
            else:
                item["analysis_status"] = "error"
                item["analysis"] = {"error": "Analyzer not initialized"}
                self._stats["errors"] += 1

    def _should_analyze(self, item: Dict) -> bool:
        req = item.get("request", {})
        method = req.get("method", "GET").upper()
        content_type = item.get("response", {}).get("content_type", "").lower()

        if method in ("POST", "PUT", "PATCH", "DELETE"):
            return True

        url = req.get("url", "").lower()
        if any(kw in url for kw in ('api', 'login', 'auth', 'admin', 'token',
                                     'session', 'account', 'user', 'password',
                                     'upload', 'search', 'query', 'callback')):
            return True

        if "?" in req.get("path", ""):
            return True

        if "json" in content_type or "xml" in content_type:
            return True

        if "html" in content_type:
            return True

        return False

    def _summarize_item(self, item: Dict) -> Dict:
        req = item.get("request", {})
        res = item.get("response", {})
        finding_count = 0
        risk_level = "none"
        if item.get("analysis") and item["analysis"].get("findings"):
            finding_count = len(item["analysis"]["findings"])
            risk_level = item["analysis"].get("risk_level", "none")

        return {
            "id": item["id"],
            "timestamp": item["timestamp"],
            "method": req.get("method", "?"),
            "host": req.get("host", "?"),
            "path": req.get("path", "?"),
            "status_code": res.get("status_code", 0),
            "content_type": res.get("content_type", "")[:30],
            "content_length": res.get("content_length", 0),
            "analysis_status": item["analysis_status"],
            "finding_count": finding_count,
            "risk_level": risk_level,
        }


_manager: Optional[SentinelManager] = None


def get_manager() -> SentinelManager:
    global _manager
    if _manager is None:
        _manager = SentinelManager()
    return _manager
