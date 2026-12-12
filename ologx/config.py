from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════


_APP_DIR      = Path.home() / "OLogX"
_CONFIG_FILE  = _APP_DIR / "config.json"
_BASELINE_DIR = _APP_DIR / "baselines"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "bf_threshold":      5,       # failed logins from one IP …
    "bf_window":         300,     # … within N seconds
    "spray_users":       4,       # distinct users from one IP
    "spray_window":      900,
    "scan_threshold":    8,       # sensitive-path probes per IP
    "http_err_ratio":    0.5,     # 4xx/5xx share per IP considered a spike
    "http_err_min":      20,      # minimum requests before ratio applies
    "spike_factor":      3.0,     # baseline diff multiplier
    "work_hours_start":  7,
    "work_hours_end":    20,
    "default_year":      0,       # 0 = current year (syslog has no year)
    "max_events":        2000000, # hard cap kept in memory
    "max_line_len":      16384,
    "top_n":             10,
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
    "show_low":          True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
