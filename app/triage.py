"""Stage 4: built-in URL triage. Pure Python, no external tool."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

from .config import load_keywords


def _ext(path: str) -> str:
    last = path.rsplit("/", 1)[-1]
    return last.rsplit(".", 1)[-1].lower() if "." in last else ""


def is_static(url: str, static_exts: set[str]) -> bool:
    try:
        return _ext(urlsplit(url).path) in static_exts
    except ValueError:
        return False


def triage(urls: list[str], kw: dict | None = None) -> dict[str, list[str]]:
    kw = kw or load_keywords()
    interesting_words = [str(w).lower() for w in kw.get("interesting", [])]
    api_markers = [str(w).lower() for w in kw.get("api_markers", [])]
    classes = {k: {str(x).lower() for x in v} for k, v in (kw.get("bug_classes") or {}).items()}

    params, js, api, interesting = [], [], [], []
    by_class: dict[str, list[str]] = {k: [] for k in classes}
    seen_param_keys = set()
    pnames = Counter()

    for url in urls:
        url = url.strip()
        if not url:
            continue
        try:
            u = urlsplit(url)
        except ValueError:
            continue
        path = u.path or "/"
        low = (path + "?" + u.query).lower()
        if _ext(path) == "js":
            js.append(url)
        if any(m in low for m in api_markers):
            api.append(url)
        if any(w in low for w in interesting_words):
            interesting.append(url)
        if u.query:
            names = sorted({k.lower() for k, _ in parse_qsl(u.query, keep_blank_values=True)})
            if not names:
                continue
            key = (u.hostname, path, tuple(names))
            if key in seen_param_keys:
                continue
            seen_param_keys.add(key)
            params.append(url)
            pnames.update(names)
            for cls, cls_names in classes.items():
                hit = [n for n in names if n in cls_names]
                if hit:
                    by_class[cls].append(f"[{','.join(hit)}] {url}")

    class_lines = []
    for cls, lines in by_class.items():
        class_lines.append(f"### {cls} ({len(lines)})")
        class_lines.extend(lines)
        class_lines.append("")

    return {
        "params.txt": params,
        "js_files.txt": sorted(set(js)),
        "api_endpoints.txt": sorted(set(api)),
        "interesting.txt": sorted(set(interesting)),
        "param_names.txt": [f"{c}\t{n}" for n, c in pnames.most_common()],
        "by_bug_class.txt": class_lines,
    }


def run_triage(all_urls: Path, out_dir: Path) -> dict[str, int]:
    urls = all_urls.read_text(errors="replace").splitlines() if all_urls.exists() else []
    res = triage(urls)
    out_dir.mkdir(parents=True, exist_ok=True)
    counts = {}
    for fname, lines in res.items():
        (out_dir / fname).write_text("\n".join(lines) + ("\n" if lines else ""))
        counts[fname] = len([l for l in lines if l and not l.startswith("### ")])
    return counts
