"""AI-Assistant notes and Claude Code prompts."""
from __future__ import annotations

import re
from pathlib import Path

from . import projects as P
from .config import PROMPTS_DIR, ROOT, load_settings
from .events import bus
from .runner import Job, JOBS, run_process, StageError

MY = "## My notes"
CL = "## Claude analysis"

STAGE_FILES = {
    "subdomains": ["01_subdomains/subdomains.txt"],
    "live_hosts": ["02_live_hosts/live_hosts.json"],
    "urls": ["03_urls/all_urls.txt"],
    "url_triage": ["04_url_triage/params.txt", "04_url_triage/by_bug_class.txt", "04_url_triage/js_files.txt",
                   "04_url_triage/api_endpoints.txt", "04_url_triage/interesting.txt"],
    "ports": ["05_ports/open_ports.txt"],
    "nuclei": ["06_nuclei/nuclei.jsonl"],
    "content": [],  # filled from 07_content/*.json
    "master": [],
}


def split_note(text: str) -> tuple[str, str, str]:
    """Return (head, my_notes, claude)."""
    i = text.find(MY)
    j = text.find(CL)
    if i == -1 and j == -1:
        return "", text.strip("\n"), ""
    if i == -1:
        return text[:j], "", text[j + len(CL):].strip("\n")
    if j == -1 or j < i:
        head = text[:i]
        my = text[i + len(MY):] if j == -1 else text[i + len(MY):]
        return head, my.strip("\n"), "" if j == -1 else text[j + len(CL):i].strip("\n")
    return text[:i], text[i + len(MY):j].strip("\n"), text[j + len(CL):].strip("\n")


def join_note(head: str, my: str, claude: str) -> str:
    head = head.rstrip("\n")
    return f"{head}\n\n{MY}\n\n{my.strip()}\n\n\n{CL}\n\n{claude.strip()}\n".lstrip("\n")


def read_note(name: str, key: str) -> dict:
    p = P.note_path(name, key)
    text = p.read_text(errors="replace") if p.exists() else ""
    head, my, cl = split_note(text)
    return {"key": key, "path": str(p.relative_to(ROOT)) if ROOT in p.parents else str(p),
            "my_notes": my, "claude": cl, "raw": text,
            "mtime": p.stat().st_mtime if p.exists() else 0}


def save_my_notes(name: str, key: str, my: str) -> dict:
    p = P.note_path(name, key)
    with P.lock_for(name):
        text = p.read_text(errors="replace") if p.exists() else ""
        head, _, cl = split_note(text)
        if not head.strip():
            head = f"# {key} notes"
        p.write_text(join_note(head, my, cl))
    return read_note(name, key)


def note_mtimes(name: str) -> dict[str, float]:
    d = P.project_dir(name) / "ai_notes"
    out = {}
    if d.exists():
        for f in d.glob("*.md"):
            out[f.name] = f.stat().st_mtime
    return out


def _rel(p: Path) -> str:
    try:
        return p.relative_to(ROOT).as_posix()
    except ValueError:
        return str(p)


def build_prompt(name: str, key: str, finding_id: int | None = None) -> str:
    data = P.load(name)
    base = P.project_dir(name)
    settings = load_settings()
    big_mb = settings["large_file_hint_mb"]
    if finding_id is not None:
        f = P.get_finding(name, finding_id)
        files = [P.finding_dir(name, f) / "finding.md"]
        body = (PROMPTS_DIR / "finding.md").read_text()
        footer = ""
    else:
        if key not in STAGE_FILES:
            raise P.ProjectError("unknown note", 404)
        rels = STAGE_FILES[key]
        files = [base / r for r in rels]
        if key == "content":
            files = sorted((base / "07_content").glob("ffuf_*.json"))
        body = (PROMPTS_DIR / f"{'master' if key == 'master' else P.STAGE_BY_KEY[key][2]}.md").read_text()
        footer = (PROMPTS_DIR / "_footer.md").read_text()
    header = (PROMPTS_DIR / "_header.md").read_text()
    big = [f for f in files if f.exists() and f.stat().st_size > big_mb * 1024 * 1024]
    hint = ""
    if big:
        hint = ("Note: these files are large: " + ", ".join(_rel(f) for f in big)
                + ". Do not read them whole. Use grep/head or the smaller files in 04_url_triage/ first.")
    missing = [f for f in files if not f.exists()]
    if missing and len(missing) == len(files) and files:
        hint += "\n(Some input files do not exist yet: the stage may not have run.)"
    note = P.note_path(name, key) if finding_id is None else None
    repl = {
        "project": data.get("name", name),
        "platform": data.get("platform") or "platform not set",
        "dir": _rel(base),
        "note": _rel(note) if note else "",
        "files": ", ".join(_rel(f) for f in files) if files else "(no output files yet)",
        "big_hint": hint,
    }
    text = header + "\n" + body + "\n" + footer
    for k, v in repl.items():
        text = text.replace("{{" + k + "}}", v)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"


async def run_claude(name: str, key: str, finding_id: int | None = None):
    settings = load_settings()
    if not settings["claude_run_enabled"]:
        raise StageError("Run with Claude is turned off. Enable it on the Settings page.")
    from .tools import path_of
    claude = path_of("claude")
    if not claude:
        raise StageError("claude CLI not found on PATH")
    jkey = f"claude:{key}" if finding_id is None else f"claude:finding:{finding_id}"
    if any(p == name and k.startswith("claude:") for (p, k) in JOBS):
        raise StageError("a Claude run is already in progress for this project")
    prompt = build_prompt(name, key, finding_id)
    job = Job(project=name, key=jkey)
    JOBS[(name, jkey)] = job
    log = P.project_dir(name) / "logs" / "claude_runs.log"
    bus.publish(name, {"type": "claude", "state": "started", "key": jkey})
    rc = None
    try:
        argv = [claude, "-p", prompt, "--allowedTools", settings["claude_allowed_tools"]]
        rc = await run_process(job, argv, name, jkey, log_file=log, cwd=ROOT, event_type="claude_log")
    except Exception as e:
        bus.publish(name, {"type": "claude_log", "stage": jkey, "line": f"[reconhive] {e.__class__.__name__}: {e}"})
    finally:
        JOBS.pop((name, jkey), None)
        P.log_activity(name, f"claude run for {jkey}: exit {rc}")
        bus.publish(name, {"type": "claude", "state": "finished", "key": jkey, "rc": rc})
