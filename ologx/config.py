from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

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

CONFIG_PROBLEMS: List[str] = []

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("an object with settings is expected")
            for k, v in data.items():
                v = float(v) if k in cfg and isinstance(cfg[k], float) and type(v) is int else v
                if k not in cfg:
                    CONFIG_PROBLEMS.append(f"unknown setting: {k}")
                elif type(v) is not type(cfg[k]) or type(v) in (int, float) and not (0 if k in ("default_year", "work_hours_start", "work_hours_end") else 0.01) <= v:
                    CONFIG_PROBLEMS.append(f"{k}: {v!r} cannot be used, {cfg[k]!r} is")
                else:
                    cfg[k] = v
    except (OSError, ValueError) as e:
        CONFIG_PROBLEMS.append(f"{_CONFIG_FILE} not read, defaults are used: {e}")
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
