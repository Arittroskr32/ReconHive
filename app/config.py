"""Paths and settings."""
from __future__ import annotations

import os
import threading
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
PROMPTS_DIR = CONFIG_DIR / "prompts"
STATIC_DIR = ROOT / "app" / "static"
PROJECTS_DIR = Path(os.environ.get("RECONHIVE_PROJECTS_DIR", ROOT / "projects")).resolve()

SETTINGS_FILE = CONFIG_DIR / "settings.yaml"
KEYWORDS_FILE = CONFIG_DIR / "keywords.yaml"

DEFAULT_SETTINGS = {
    "default_rate_limit": 10,
    "http_timeout": 10,
    "naabu_top_ports": 100,
    "katana_depth": 3,
    "nuclei_severity": "medium,high,critical",
    "nuclei_tags": "exposure,misconfig,takeover,cve,default-login",
    "ffuf_wordlist": "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
    "ffuf_match_codes": "200,204,301,302,307,401,403",
    "claude_run_enabled": False,
    "claude_allowed_tools": "Read,Edit,Write",
    "max_import_mb": 2048,
    "export_large_file_mb": 50,
    "large_file_hint_mb": 2,
}

_lock = threading.Lock()


def load_settings() -> dict:
    data = {}
    if SETTINGS_FILE.exists():
        data = yaml.safe_load(SETTINGS_FILE.read_text()) or {}
    out = dict(DEFAULT_SETTINGS)
    out.update({k: v for k, v in data.items() if k in DEFAULT_SETTINGS})
    return out


def save_settings(new: dict) -> dict:
    with _lock:
        cur = load_settings()
        for k, v in new.items():
            if k not in DEFAULT_SETTINGS:
                continue
            default = DEFAULT_SETTINGS[k]
            if isinstance(default, bool):
                v = bool(v)
            elif isinstance(default, int):
                v = int(v)
            else:
                v = str(v)
            cur[k] = v
        SETTINGS_FILE.write_text(
            "# ReconHive global settings. Edited from the Settings page.\n"
            + yaml.safe_dump(cur, sort_keys=False)
        )
        return cur


def load_keywords() -> dict:
    if KEYWORDS_FILE.exists():
        return yaml.safe_load(KEYWORDS_FILE.read_text()) or {}
    return {}
