import json
import os
from pathlib import Path
from typing import Dict, Any


def default_config() -> Dict[str, Any]:
    return {"warn_days": 30, "output": "text", "timeout": None, "retries": 0, "backoff": 0.5, "backoff_jitter": 0.0, "retryable_errors": [], "retryable_exceptions": []}


def config_paths() -> Dict[str, Path]:
    paths = {}
    # Windows APPDATA
    appdata = os.getenv("APPDATA")
    if appdata:
        paths["windows"] = Path(appdata) / "all_in_one_cyber" / "config.json"
    # XDG
    xdg = os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config"
    paths["xdg"] = Path(xdg) / "all_in_one_cyber" / "config.json"
    # project-local
    paths["local"] = Path.cwd() / "all_in_one_cyber_config.json"
    return paths


def load_config() -> Dict[str, Any]:
    # precedence: env override, project-local, APPDATA, XDG
    env = os.getenv("ALLINONE_CONFIG")
    if env and Path(env).exists():
        try:
            return json.loads(Path(env).read_text())
        except Exception:
            return default_config()

    for key, path in config_paths().items():
        if path.exists():
            try:
                return json.loads(path.read_text())
            except Exception:
                continue

    return default_config()
