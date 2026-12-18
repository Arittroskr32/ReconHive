"""Project folders, project.json, import / export, findings."""
from __future__ import annotations

import io
import json
import re
import shutil
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .config import PROJECTS_DIR, CONFIG_DIR, load_settings
from .scope import split_lines

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SCHEMA_VERSION = 1

STAGES = [
    # id, key, folder, title
    ("01", "subdomains", "01_subdomains", "Subdomains"),
    ("02", "live_hosts", "02_live_hosts", "Live hosts"),
    ("03", "urls", "03_urls", "URLs"),
    ("04", "url_triage", "04_url_triage", "URL triage"),
    ("05", "ports", "05_ports", "Ports"),
    ("06", "nuclei", "06_nuclei", "Nuclei"),
    ("07", "content", "07_content", "Content (ffuf)"),
]
STAGE_BY_KEY = {s[1]: s for s in STAGES}
NOTE_TEMPLATE = "# {title} notes\n\n## My notes\n\n\n## Claude analysis\n\n_(empty: paste the Claude prompt into Claude Code CLI, or use Run with Claude)_\n"

_locks: dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


class ProjectError(Exception):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lock_for(name: str) -> threading.RLock:
    with _locks_guard:
        return _locks.setdefault(name, threading.RLock())


def validate_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not NAME_RE.match(name) or ".." in name:
        raise ProjectError("Project name must be 1-64 chars: a-z 0-9 . _ - (start with a letter or digit)")
    return name


def project_dir(name: str) -> Path:
    name = validate_name(name)
    p = (PROJECTS_DIR / name).resolve()
    if p.parent != PROJECTS_DIR:
        raise ProjectError("bad project path")
    return p


def safe_join(base: Path, rel: str) -> Path:
    """Join a user-supplied relative path under base, refusing escapes."""
    rel = (rel or "").replace("\\", "/").lstrip("/")
    p = (base / rel).resolve()
    if p != base and base not in p.parents:
        raise ProjectError("path escapes project folder")
    return p


def note_path(name: str, key: str) -> Path:
    d = project_dir(name) / "ai_notes"
    if key == "master":
        return d / "master_report.md"
    st = STAGE_BY_KEY.get(key)
    if not st:
        raise ProjectError("unknown stage", 404)
    return d / f"{st[2]}_note.md"


def exists(name: str) -> bool:
    try:
        return (project_dir(name) / "project.json").exists()
    except ProjectError:
        return False


def load(name: str) -> dict:
    p = project_dir(name) / "project.json"
    if not p.exists():
        raise ProjectError("project not found", 404)
    return json.loads(p.read_text())


def save(name: str, data: dict) -> dict:
    with lock_for(name):
        data["updated_at"] = now()
        p = project_dir(name) / "project.json"
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2))
        tmp.replace(p)
    return data


def update(name: str, fn) -> dict:
    """Read-modify-write project.json under the project lock."""
    with lock_for(name):
        data = load(name)
        fn(data)
        return save(name, data)


def ensure_layout(name: str, data: dict | None = None):
    base = project_dir(name)
    for _, key, folder, title in STAGES:
        (base / folder).mkdir(parents=True, exist_ok=True)
    (base / "ai_notes").mkdir(exist_ok=True)
    (base / "findings").mkdir(exist_ok=True)
    (base / "logs").mkdir(exist_ok=True)
    for _, key, folder, title in STAGES:
        np = note_path(name, key)
        if not np.exists():
            np.write_text(NOTE_TEMPLATE.format(title=title))
    mp = note_path(name, "master")
    if not mp.exists():
        mp.write_text(NOTE_TEMPLATE.replace("{title} notes", "Master report").format(title=""))


def parse_headers(text) -> dict:
    if isinstance(text, dict):
        return {str(k).strip(): str(v).strip() for k, v in text.items() if str(k).strip()}
    out = {}
    for line in (text or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip()
            if k and re.match(r"^[A-Za-z0-9-]+$", k):
                out[k] = v.strip().replace("\r", "").replace("\n", "")
    return out


def create(payload: dict) -> dict:
    name = validate_name(payload.get("name", ""))
    if exists(name):
        raise ProjectError("a project with this name already exists", 409)
    in_scope = split_lines(payload.get("in_scope", ""))
    if not in_scope:
        raise ProjectError("in-scope targets are required")
    settings = load_settings()
    data = {
        "schema_version": SCHEMA_VERSION,
        "name": name,
        "platform": payload.get("platform", "") or "",
        "program_url": payload.get("program_url", "") or "",
        "description": payload.get("description", "") or "",
        "created_at": now(),
        "updated_at": now(),
        "scope": {
            "in": in_scope,
            "out": split_lines(payload.get("out_scope", "")),
            "treat_root_as_wildcard": bool(payload.get("treat_root_as_wildcard", False)),
        },
        "settings": {
            "headers": parse_headers(payload.get("headers", "")),
            "rate_limit": int(payload.get("rate_limit") or settings["default_rate_limit"]),
            "port_scan_allowed": bool(payload.get("port_scan_allowed", False)),
            "extra_flags": {},
        },
        "stages": {key: {"status": "pending"} for _, key, _, _ in STAGES},
        "triage": {},
        "findings": [],
    }
    project_dir(name).mkdir(parents=True, exist_ok=False)
    save(name, data)
    ensure_layout(name)
    log_activity(name, f"project created (in-scope: {len(in_scope)} rules)")
    return data


def list_projects() -> list[dict]:
    out = []
    if not PROJECTS_DIR.exists():
        return out
    for d in sorted(PROJECTS_DIR.iterdir()):
        pj = d / "project.json"
        if not d.is_dir() or not pj.exists():
            continue
        try:
            data = json.loads(pj.read_text())
        except Exception:
            continue
        stages = data.get("stages", {})
        done = sum(1 for k, v in stages.items() if v.get("status") == "done")
        last = max((v.get("last_run", "") for v in stages.values()), default="")
        tested = sum(1 for v in data.get("triage", {}).values() if v.get("tested"))
        out.append({
            "name": data.get("name", d.name),
            "platform": data.get("platform", ""),
            "created_at": data.get("created_at", ""),
            "updated_at": data.get("updated_at", ""),
            "last_run": last,
            "stages_done": done,
            "stages_total": len(STAGES),
            "findings": len(data.get("findings", [])),
            "hosts_tested": tested,
        })
    out.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
    return out


def delete(name: str):
    d = project_dir(name)
    if not d.exists():
        raise ProjectError("project not found", 404)
    shutil.rmtree(d)


def log_activity(name: str, msg: str):
    try:
        d = project_dir(name) / "logs"
        d.mkdir(exist_ok=True)
        with open(d / "activity.log", "a") as f:
            f.write(f"{now()}  {msg}\n")
    except Exception:
        pass


# ---------------------------------------------------------------- export ---
def export_zip(name: str, exclude_large: bool = False, strip_headers: bool = False) -> bytes:
    base = project_dir(name)
    if not (base / "project.json").exists():
        raise ProjectError("project not found", 404)
    limit = load_settings()["export_large_file_mb"] * 1024 * 1024
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(base.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(base).as_posix()
            arc = f"{name}/{rel}"
            if rel == "project.json":
                data = json.loads(p.read_text())
                if strip_headers:
                    data.setdefault("settings", {})["headers"] = {}
                z.writestr(arc, json.dumps(data, indent=2))
                continue
            if exclude_large and p.stat().st_size > limit:
                continue
            z.write(p, arc)
    return buf.getvalue()


# ---------------------------------------------------------------- import ---
def import_zip(src, mode: str = "") -> dict:
    """src: bytes, a path or a file object. mode: '' (fail on conflict), 'overwrite', or 'copy'."""
    max_bytes = load_settings()["max_import_mb"] * 1024 * 1024
    if isinstance(src, (bytes, bytearray)):
        src = io.BytesIO(src)
    try:
        z = zipfile.ZipFile(src)
    except zipfile.BadZipFile:
        raise ProjectError("not a valid .zip file")
    infos = z.infolist()
    total = 0
    for i in infos:
        n = i.filename.replace("\\", "/")
        pp = PurePosixPath(n)
        if n.startswith("/") or ".." in pp.parts or (len(n) > 1 and n[1] == ":"):
            raise ProjectError(f"unsafe path in zip: {i.filename}")
        # reject symlinks stored in the zip
        if (i.external_attr >> 16) & 0o170000 == 0o120000:
            raise ProjectError(f"symlink in zip not allowed: {i.filename}")
        total += i.file_size
        if total > max_bytes:
            raise ProjectError("zip is larger than the import size limit")
    names = [i.filename.replace("\\", "/") for i in infos]
    if "project.json" in names:
        prefix = ""
    else:
        cands = [n for n in names if n.count("/") == 1 and n.endswith("/project.json")]
        if len(cands) != 1:
            raise ProjectError("zip does not contain a ReconHive project.json")
        prefix = cands[0][: -len("project.json")]
    try:
        data = json.loads(z.read(prefix + "project.json"))
    except Exception:
        raise ProjectError("project.json in zip is not valid JSON")
    if not isinstance(data, dict) or "scope" not in data or "name" not in data:
        raise ProjectError("project.json is missing required fields (name, scope)")
    name = validate_name(str(data["name"]))
    if exists(name):
        if mode == "overwrite":
            delete(name)
        elif mode == "copy":
            i = 2
            while exists(f"{name}-{i}"):
                i += 1
            name = f"{name}-{i}"
        else:
            raise ProjectError(f"project '{name}' already exists", 409)
    base = project_dir(name)
    base.mkdir(parents=True)
    for i in infos:
        n = i.filename.replace("\\", "/")
        if not n.startswith(prefix) or n.endswith("/"):
            continue
        rel = n[len(prefix):]
        if not rel:
            continue
        dest = safe_join(base, rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with z.open(i) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out)
    data["name"] = name
    data.setdefault("stages", {})
    for _, key, _, _ in STAGES:
        st = data["stages"].setdefault(key, {"status": "pending"})
        if st.get("status") == "running":
            st["status"] = "error"
            st["message"] = "was running when exported"
    data.setdefault("triage", {})
    data.setdefault("findings", [])
    data.setdefault("settings", {}).setdefault("extra_flags", {})
    save(name, data)
    ensure_layout(name)
    log_activity(name, "project imported from zip")
    return data


# -------------------------------------------------------------- findings ---
SEVERITIES = ["info", "low", "medium", "high", "critical"]
FINDING_STATUSES = ["idea", "testing", "confirmed", "reported", "duplicate", "n/a", "resolved"]


def _slug(s: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
    return s[:40] or "finding"


def finding_dir(name: str, f: dict) -> Path:
    return project_dir(name) / "findings" / f"{f['id']:03d}_{f['slug']}"


def create_finding(name: str, payload: dict) -> dict:
    title = (payload.get("title") or "").strip() or "Untitled finding"
    sev = payload.get("severity", "info")
    if sev not in SEVERITIES:
        sev = "info"
    result = {}

    def fn(data):
        fid = max([f["id"] for f in data.get("findings", [])] + [0]) + 1
        f = {
            "id": fid, "title": title, "slug": _slug(title),
            "host": (payload.get("host") or "").strip(),
            "severity": sev, "status": "idea", "created_at": now(),
        }
        data.setdefault("findings", []).append(f)
        result.update(f)

    update(name, fn)
    d = finding_dir(name, result)
    (d / "attachments").mkdir(parents=True, exist_ok=True)
    tpl = (CONFIG_DIR / "report_template.md").read_text()
    body = (tpl.replace("{title}", result["title"]).replace("{host}", result["host"] or "-")
               .replace("{severity}", sev).replace("{status}", "idea")
               .replace("{created}", result["created_at"])
               .replace("{notes}", payload.get("notes", "") or ""))
    (d / "finding.md").write_text(body)
    log_activity(name, f"finding #{result['id']} created: {title}")
    return result


def get_finding(name: str, fid: int) -> dict:
    data = load(name)
    for f in data.get("findings", []):
        if f["id"] == fid:
            return f
    raise ProjectError("finding not found", 404)


def update_finding(name: str, fid: int, payload: dict) -> dict:
    res = {}

    def fn(data):
        for f in data.get("findings", []):
            if f["id"] == fid:
                if "title" in payload:
                    f["title"] = str(payload["title"])[:200]
                if payload.get("severity") in SEVERITIES:
                    f["severity"] = payload["severity"]
                if payload.get("status") in FINDING_STATUSES:
                    f["status"] = payload["status"]
                if "host" in payload:
                    f["host"] = str(payload["host"])[:300]
                res.update(f)
                return
        raise ProjectError("finding not found", 404)

    update(name, fn)
    if "body" in payload:
        (finding_dir(name, res) / "finding.md").write_text(str(payload["body"]))
    return res


def delete_finding(name: str, fid: int):
    f = get_finding(name, fid)
    d = finding_dir(name, f)
    update(name, lambda data: data.__setitem__("findings", [x for x in data["findings"] if x["id"] != fid]))
    if d.exists():
        shutil.rmtree(d)
