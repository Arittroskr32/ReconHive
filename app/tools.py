"""External tool detection."""
from __future__ import annotations

import shutil
import subprocess

TOOLS = {
    "subfinder": {"install": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "required": True},
    "httpx": {"install": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest", "required": True},
    "gau": {"install": "go install -v github.com/lc/gau/v2/cmd/gau@latest", "required": True},
    "katana": {"install": "go install -v github.com/projectdiscovery/katana/cmd/katana@latest", "required": True},
    "naabu": {"install": "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest   (needs libpcap-dev)", "required": True},
    "nuclei": {"install": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "required": True},
    "ffuf": {"install": "go install -v github.com/ffuf/ffuf/v2@latest", "required": False},
    "claude": {"install": "npm install -g @anthropic-ai/claude-code", "required": False},
}

_cache: dict | None = None


def _httpx_is_projectdiscovery(path: str) -> bool:
    try:
        out = subprocess.run([path, "-h"], capture_output=True, text=True, timeout=10)
        text = (out.stdout or "") + (out.stderr or "")
        return "tech-detect" in text or "projectdiscovery" in text.lower()
    except Exception:
        return False


def check(refresh: bool = False) -> dict:
    global _cache
    if _cache is not None and not refresh:
        return _cache
    res = {}
    for name, meta in TOOLS.items():
        path = shutil.which(name)
        info = {"found": bool(path), "path": path or "", "install": meta["install"],
                "required": meta["required"], "warning": ""}
        if name == "httpx" and path and not _httpx_is_projectdiscovery(path):
            info["found"] = False
            info["warning"] = ("The httpx on your PATH looks like the Python httpx CLI, not ProjectDiscovery httpx. "
                               "Put ~/go/bin first in PATH.")
        res[name] = info
    _cache = res
    return res


def path_of(name: str) -> str | None:
    info = check().get(name)
    if info and info["found"]:
        return info["path"]
    return None
