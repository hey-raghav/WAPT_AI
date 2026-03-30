"""
WAPT-AI — Plugin Manager
Drop custom scanner plugins into plugins/ directory
"""

import importlib.util
import inspect
from pathlib import Path
from typing import Dict, List, Optional, Type
from utils.logger import get_logger

logger = get_logger(__name__)


class PluginBase:
    """Base class for WAPT-AI scanner plugins."""
    name:        str = "Unnamed Plugin"
    version:     str = "1.0.0"
    author:      str = "Unknown"
    description: str = "No description"
    enabled:     bool = False  # Override to True in your plugin

    def __init__(self, http_client, config: Dict):
        self.http   = http_client
        self.config = config

    def scan(self, url: str, context: Dict) -> List[Dict]:
        """Run plugin against URL. Return list of finding dicts."""
        raise NotImplementedError

    def _vuln(self, vtype, severity, url, evidence, description, remediation, **extra) -> Dict:
        v = dict(type=vtype, severity=severity, url=url, evidence=evidence,
                 description=description, remediation=remediation)
        v.update(extra)
        return v


class PluginManager:

    def __init__(self, http_client, config: Dict):
        self.http    = http_client
        self.config  = config
        self.plugins: Dict[str, PluginBase] = {}
        plugin_dir   = config.get('plugin_manager', {}).get('directory', 'plugins')
        self.plugin_dir = Path(plugin_dir)

    def load(self) -> int:
        if not self.plugin_dir.exists():
            self.plugin_dir.mkdir(parents=True, exist_ok=True)
            return 0

        count = 0
        for f in self.plugin_dir.glob('*.py'):
            if f.name.startswith('_'):
                continue
            cls = self._load_file(f)
            if cls:
                inst = cls(self.http, self.config)
                self.plugins[cls.__name__] = inst
                count += 1
                logger.info(f"Plugin loaded: {inst.name} v{inst.version}")
        logger.info(f"{count} plugin(s) loaded")
        return count

    def _load_file(self, path: Path) -> Optional[Type[PluginBase]]:
        try:
            spec = importlib.util.spec_from_file_location(path.stem, path)
            mod  = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            for _, obj in inspect.getmembers(mod, inspect.isclass):
                if issubclass(obj, PluginBase) and obj is not PluginBase:
                    return obj
        except Exception as e:
            logger.error(f"Plugin load error {path.name}: {e}")
        return None

    def run(self, url: str, context: Dict) -> List[Dict]:
        results = []
        for plugin in self.plugins.values():
            if not plugin.enabled:
                continue
            try:
                results.extend(plugin.scan(url, context))
            except Exception as e:
                logger.error(f"Plugin {plugin.name} error: {e}")
        return results

    def list(self) -> List[Dict]:
        return [
            dict(name=p.name, version=p.version, author=p.author,
                 description=p.description, enabled=p.enabled)
            for p in self.plugins.values()
        ]
