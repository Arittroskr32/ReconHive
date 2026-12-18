"""The recon pipeline: one function per stage + the orchestrator."""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import projects as P
from .config import load_settings, load_keywords, ROOT
from .events import bus
from .runner import (Job, JOBS, Stopped, StageSkip, StageError, run_process,
                     parse_extra_flags, display_cmd, stop_job)
from .scope import Scope, parse_target, URL_PREFIX
from .tools import path_of
from .triage import run_triage, is_static

RUN_ALL_ORDER = ["subdomains", "live_hosts", "urls", "url_triage", "ports", "nuclei"]
RUN_ALL_JOBS: dict[str, dict] = {}


# ----------------------------------------------------------------- context --
@dataclass
class Ctx:
    name: str
    key: str
    project: dict
    scope: Scope
    settings: dict
    base: Path
    folder: Path
    job: Job | None = None
    params: dict | None = None

    @property
    def rate(self) -> int:
        return max(1, int(self.project.get("settings", {}).get("rate_limit") or self.settings["default_rate_limit"]))

    def headers_args(self) -> list[str]:
        out = []
        for k, v in (self.project.get("settings", {}).get("headers") or {}).items():
            out += ["-H", f"{k}: {v}"]
        return out

    def extra(self, tool: str) -> list[str]:
        return parse_extra_flags((self.project.get("settings", {}).get("extra_flags") or {}).get(tool, ""))

    def tool(self, name: str, required=True) -> str | None:
        p = path_of(name)
        if not p and required:
            raise ToolMissing(name)
        return p

    def log(self, line: str):
        with open(self.folder / "run.log", "a") as f:
            f.write(line + "\n")
        bus.publish(self.name, {"type": "log", "stage": self.key, "line": line})

    async def run(self, argv, stdin_file=None) -> int:
        return await run_process(self.job, argv, self.name, self.key,
                                 log_file=self.folder / "run.log", stdin_file=stdin_file, cwd=self.base)


class ToolMissing(Exception):
    def __init__(self, tool):
        super().__init__(tool)
        self.tool = tool


def make_ctx(name: str, key: str, params=None) -> Ctx:
    data = P.load(name)
    base = P.project_dir(name)
    folder = base / P.STAGE_BY_KEY[key][2]
    folder.mkdir(parents=True, exist_ok=True)
    return Ctx(name=name, key=key, project=data, scope=Scope.from_project(data),
               settings=load_settings(), base=base, folder=folder, params=params or {})


# ----------------------------------------------------------------- helpers --
def read_lines(p: Path) -> list[str]:
    if not p.exists():
        return []
    return [l.strip() for l in p.read_text(errors="replace").splitlines() if l.strip()]


def write_lines(p: Path, lines) -> int:
    lines = list(lines)
    p.write_text("\n".join(lines) + ("\n" if lines else ""))
    return len(lines)


def uniq(seq):
    seen, out = set(), []
    for s in seq:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def host_of(line: str) -> str:
    t = parse_target(line)
    return t.host if t else ""


def tool_bin(name: str) -> str:
    return path_of(name) or name


# ------------------------------------------------------------------ stages --
# Each stage: commands(ctx) -> list of argv (used for preview AND run),
#             run(ctx) -> dict result.

# Stage 1 --------------------------------------------------------------------
def s1_commands(ctx: Ctx):
    f = ctx.folder
    return [[tool_bin("subfinder"), "-dL", str(f / "_input_roots.txt"), "-all", "-silent",
             "-o", str(f / "raw_subfinder.txt")] + ctx.extra("subfinder")]


async def s1_run(ctx: Ctx):
    roots = ctx.scope.subfinder_roots()
    if not roots:
        raise StageSkip("No wildcard (*.domain) rules in scope. Subfinder only runs on wildcards; "
                        "exact domains and URLs go straight to the Live hosts stage.")
    ctx.tool("subfinder")
    write_lines(ctx.folder / "_input_roots.txt", roots)
    (ctx.folder / "raw_subfinder.txt").unlink(missing_ok=True)
    rc = await ctx.run(s1_commands(ctx)[0])
    if rc != 0:
        raise StageError(f"subfinder exited with code {rc}")
    hosts = uniq(sorted(h for h in (host_of(l) for l in read_lines(ctx.folder / "raw_subfinder.txt")) if h))
    kept, dropped = ctx.scope.filter(hosts)
    write_lines(ctx.folder / "_filtered_out.txt", dropped)
    n = write_lines(ctx.folder / "subdomains.txt", kept)
    return {"count": n, "filtered": len(dropped), "summary": f"{n} subdomains ({len(dropped)} filtered out)"}


# Stage 2 --------------------------------------------------------------------
def s2_commands(ctx: Ctx):
    f = ctx.folder
    s = ctx.settings
    return [[tool_bin("httpx"), "-l", str(f / "_input.txt"), "-sc", "-title", "-td", "-server", "-cl",
             "-ip", "-cname", "-fhr", "-silent", "-json", "-o", str(f / "raw_httpx.json"),
             "-rl", str(ctx.rate), "-timeout", str(s["http_timeout"])] + ctx.headers_args() + ctx.extra("httpx")]


async def s2_run(ctx: Ctx):
    subs = read_lines(ctx.base / "01_subdomains" / "subdomains.txt")
    inputs = uniq(subs + ctx.scope.direct_hosts() + ctx.scope.direct_urls() + ctx.scope.ip_targets())
    kept, dropped = ctx.scope.filter(inputs)
    if not kept:
        raise StageSkip("Nothing to probe yet. Run Subdomains first, or add exact domains/URLs to scope.")
    ctx.tool("httpx")
    write_lines(ctx.folder / "_input.txt", kept)
    (ctx.folder / "raw_httpx.json").unlink(missing_ok=True)
    rc = await ctx.run(s2_commands(ctx)[0])
    if rc != 0:
        raise StageError(f"httpx exited with code {rc}")
    rows, urls, out = [], [], []
    for line in read_lines(ctx.folder / "raw_httpx.json"):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = obj.get("url") or ""
        if not url:
            continue
        if not ctx.scope.is_in(url):
            out.append(url)
            continue
        rows.append(line)
        urls.append(url)
    write_lines(ctx.folder / "live_hosts.json", rows)
    write_lines(ctx.folder / "_filtered_out.txt", dropped + out)
    n = write_lines(ctx.folder / "live_hosts.txt", uniq(urls))
    return {"count": n, "filtered": len(dropped) + len(out), "summary": f"{n} live hosts"}


# Stage 3 --------------------------------------------------------------------
def _katana_out_scope(ctx: Ctx) -> list[str]:
    args = []
    for r in ctx.scope.out_rules:
        if r.kind == URL_PREFIX and r.path:
            args += ["-cos", re.escape(f"{r.host}{r.path}")]
    return args


def s3_commands(ctx: Ctx):
    f = ctx.folder
    live = ctx.base / "02_live_hosts" / "live_hosts.txt"
    return [
        [tool_bin("gau"), "--subs", "--threads", "5", "--o", str(f / "raw_gau.txt")] + ctx.extra("gau"),
        [tool_bin("katana"), "-list", str(live), "-d", str(ctx.settings["katana_depth"]), "-jc", "-kf", "all",
         "-fs", "fqdn", "-silent", "-rl", str(ctx.rate), "-o", str(f / "raw_katana.txt")]
        + _katana_out_scope(ctx) + ctx.headers_args() + ctx.extra("katana"),
    ]


async def s3_run(ctx: Ctx):
    gau, katana = path_of("gau"), path_of("katana")
    if not gau and not katana:
        raise ToolMissing("gau, katana")
    cmds = s3_commands(ctx)
    live = ctx.base / "02_live_hosts" / "live_hosts.txt"
    seeds = uniq(ctx.scope.subfinder_roots() + ctx.scope.direct_hosts() + ctx.scope.url_hosts())
    for f in ("raw_gau.txt", "raw_katana.txt"):
        (ctx.folder / f).unlink(missing_ok=True)
    ran = 0
    if gau and seeds:
        write_lines(ctx.folder / "_gau_input.txt", seeds)
        rc = await ctx.run(cmds[0], stdin_file=ctx.folder / "_gau_input.txt")
        ran += 1
        if rc != 0:
            ctx.log(f"[reconhive] gau exited with {rc}, continuing with katana")
    elif not gau:
        ctx.log("[reconhive] gau not installed, skipping archive URLs")
    if katana and read_lines(live):
        rc = await ctx.run(cmds[1])
        ran += 1
        if rc != 0:
            ctx.log(f"[reconhive] katana exited with {rc}")
    elif not katana:
        ctx.log("[reconhive] katana not installed, skipping crawl")
    else:
        ctx.log("[reconhive] no live hosts yet, skipping katana (run Live hosts first)")
    if not ran:
        raise StageSkip("Nothing to do: no seeds for gau and no live hosts for katana.")
    static_exts = set(load_keywords().get("static_extensions", []))
    merged = uniq(read_lines(ctx.folder / "raw_gau.txt") + read_lines(ctx.folder / "raw_katana.txt"))
    static = [u for u in merged if is_static(u, static_exts)]
    rest = [u for u in merged if not is_static(u, static_exts)]
    kept, dropped = ctx.scope.filter(rest)
    write_lines(ctx.folder / "_static_dropped.txt", static)
    write_lines(ctx.folder / "_filtered_out.txt", dropped)
    n = write_lines(ctx.folder / "all_urls.txt", sorted(kept))
    return {"count": n, "filtered": len(dropped),
            "summary": f"{n} URLs ({len(static)} static dropped, {len(dropped)} out of scope)"}


# Stage 4 --------------------------------------------------------------------
def s4_commands(ctx: Ctx):
    return [["(built-in)", "triage", "03_urls/all_urls.txt", "->", "04_url_triage/"]]


async def s4_run(ctx: Ctx):
    src = ctx.base / "03_urls" / "all_urls.txt"
    if not read_lines(src):
        raise StageSkip("No URLs yet. Run the URLs stage first.")
    ctx.log("[reconhive] running built-in URL triage")
    counts = await asyncio.to_thread(run_triage, src, ctx.folder)
    for k, v in counts.items():
        ctx.log(f"  {k:20s} {v}")
    return {"count": counts.get("params.txt", 0), "counts": counts,
            "summary": ", ".join(f"{v} {k.replace('.txt', '')}" for k, v in counts.items() if k != "by_bug_class.txt")}


# Stage 5 --------------------------------------------------------------------
def s5_commands(ctx: Ctx):
    f = ctx.folder
    argv = [tool_bin("naabu"), "-list", str(f / "_input.txt"), "-top-ports", str(ctx.settings["naabu_top_ports"]),
            "-rate", str(ctx.rate * 10), "-ec", "-silent", "-o", str(f / "raw_naabu.txt")]
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        argv += ["-scan-type", "c"]
    return [argv + ctx.extra("naabu")]


async def s5_run(ctx: Ctx):
    if not ctx.project.get("settings", {}).get("port_scan_allowed"):
        raise StageSkip("Port scanning is not allowed for this project (turn it on in project settings "
                        "only if the program permits it).")
    subs = read_lines(ctx.base / "01_subdomains" / "subdomains.txt")
    hosts = uniq(subs + ctx.scope.direct_hosts() + ctx.scope.url_hosts() + ctx.scope.ip_targets())
    # url_hosts are path-limited rules; the host itself is allowed only if another rule covers it
    kept = [h for h in hosts if ctx.scope.is_in(h) or h in ctx.scope.ip_targets()]
    if not kept:
        raise StageSkip("No hosts to scan.")
    ctx.tool("naabu")
    write_lines(ctx.folder / "_input.txt", kept)
    (ctx.folder / "raw_naabu.txt").unlink(missing_ok=True)
    rc = await ctx.run(s5_commands(ctx)[0])
    if rc != 0:
        raise StageError(f"naabu exited with code {rc}")
    lines = uniq(read_lines(ctx.folder / "raw_naabu.txt"))
    good, bad = ctx.scope.filter(lines, key=lambda l: l.rsplit(":", 1)[0])
    write_lines(ctx.folder / "_filtered_out.txt", bad)
    n = write_lines(ctx.folder / "open_ports.txt", good)
    return {"count": n, "summary": f"{n} open host:port"}


# Stage 6 --------------------------------------------------------------------
def s6_commands(ctx: Ctx):
    s = ctx.settings
    live = ctx.base / "02_live_hosts" / "live_hosts.txt"
    argv = [tool_bin("nuclei"), "-l", str(live)]
    if s["nuclei_severity"]:
        argv += ["-severity", s["nuclei_severity"]]
    if s["nuclei_tags"]:
        argv += ["-tags", s["nuclei_tags"]]
    argv += ["-rl", str(ctx.rate), "-timeout", str(s["http_timeout"]), "-silent", "-nc",
             "-jsonl", "-o", str(ctx.folder / "raw_nuclei.jsonl")]
    return [argv + ctx.headers_args() + ctx.extra("nuclei")]


async def s6_run(ctx: Ctx):
    live = ctx.base / "02_live_hosts" / "live_hosts.txt"
    if not read_lines(live):
        raise StageSkip("No live hosts. Run the Live hosts stage first.")
    ctx.tool("nuclei")
    (ctx.folder / "raw_nuclei.jsonl").unlink(missing_ok=True)
    rc = await ctx.run(s6_commands(ctx)[0])
    if rc != 0:
        tail = (ctx.folder / "run.log").read_text(errors="replace")[-3000:].lower()
        if "no templates" in tail:
            raise StageError("nuclei has no templates. Press 'Update nuclei templates' on the Settings page "
                             "(or run: nuclei -update-templates), then re-run.")
        raise StageError(f"nuclei exited with code {rc}")
    rows, text = [], []
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
    parsed = []
    for line in read_lines(ctx.folder / "raw_nuclei.jsonl"):
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        where = o.get("matched-at") or o.get("host") or ""
        if where and not ctx.scope.is_in(where):
            continue
        parsed.append((sev_order.get(o.get("info", {}).get("severity", "unknown"), 5), line, o))
    parsed.sort(key=lambda x: x[0])
    for _, line, o in parsed:
        info = o.get("info", {})
        ex = o.get("extracted-results") or []
        text.append(f"[{info.get('severity', '?')}] [{o.get('template-id', '?')}] [{o.get('type', '?')}] "
                    f"{o.get('matched-at') or o.get('host', '')}" + (f"  {ex[:3]}" if ex else "")
                    + f"  ({info.get('name', '')})")
        rows.append(line)
    write_lines(ctx.folder / "nuclei.jsonl", rows)
    n = write_lines(ctx.folder / "nuclei_results.txt", text)
    return {"count": n, "summary": f"{n} findings"}


# Stage 7 --------------------------------------------------------------------
def _ffuf_slug(target: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", target.lower().split("://", 1)[-1]).strip("_")[:80] or "target"


def s7_commands(ctx: Ctx):
    target = (ctx.params or {}).get("target") or "https://HOST"
    s = ctx.settings
    wl = s["ffuf_wordlist"] or "<set ffuf_wordlist in Settings>"
    slug = _ffuf_slug(target)
    return [[tool_bin("ffuf"), "-u", target.rstrip("/") + "/FUZZ", "-w", wl, "-mc", s["ffuf_match_codes"],
             "-ac", "-rate", str(ctx.rate), "-of", "json", "-o", str(ctx.folder / f"ffuf_{slug}.json"),
             "-noninteractive", "-s"] + ctx.headers_args() + ctx.extra("ffuf")]


async def s7_run(ctx: Ctx):
    target = ((ctx.params or {}).get("target") or "").strip()
    if not target:
        raise StageError("Pick one target URL for ffuf (from the Live hosts list).")
    if "://" not in target:
        target = "https://" + target
    ctx.params["target"] = target
    if not ctx.scope.is_in(target):
        raise StageError(f"{target} is NOT in scope. Refusing to run ffuf.")
    wl = ctx.settings["ffuf_wordlist"]
    if not wl or not Path(wl).is_file():
        raise StageError("Set a valid ffuf_wordlist path on the Settings page first.")
    ctx.tool("ffuf")
    argv = s7_commands(ctx)[0]
    rc = await ctx.run(argv)
    if rc != 0:
        raise StageError(f"ffuf exited with code {rc}")
    out = ctx.folder / f"ffuf_{_ffuf_slug(target)}.json"
    lines = []
    try:
        res = json.loads(out.read_text()).get("results", [])
        for r in res:
            lines.append(f"{r.get('status')}\t{r.get('length')}\t{r.get('url')}")
    except Exception:
        res = []
    write_lines(out.with_suffix(".txt"), lines)
    return {"count": len(lines), "summary": f"{len(lines)} paths on {target}"}


STAGE_IMPL = {
    "subdomains": (s1_commands, s1_run, ["subdomains.txt"]),
    "live_hosts": (s2_commands, s2_run, ["live_hosts.txt", "live_hosts.json"]),
    "urls": (s3_commands, s3_run, ["all_urls.txt"]),
    "url_triage": (s4_commands, s4_run, ["params.txt", "interesting.txt"]),
    "ports": (s5_commands, s5_run, ["open_ports.txt"]),
    "nuclei": (s6_commands, s6_run, ["nuclei_results.txt", "nuclei.jsonl"]),
    "content": (s7_commands, s7_run, []),
}

STAGE_TOOLS = {"subdomains": ["subfinder"], "live_hosts": ["httpx"], "urls": ["gau", "katana"],
               "url_triage": [], "ports": ["naabu"], "nuclei": ["nuclei"], "content": ["ffuf"]}


def preview(name: str, key: str, params=None) -> list[str]:
    ctx = make_ctx(name, key, params)
    try:
        return [display_cmd(a) if a[0] != "(built-in)" else " ".join(a) for a in STAGE_IMPL[key][0](ctx)]
    except StageError as e:
        return [f"# error: {e}"]


# ----------------------------------------------------------- orchestrator --
def _set_stage(name: str, key: str, **fields):
    def fn(data):
        st = data.setdefault("stages", {}).setdefault(key, {})
        for k, v in fields.items():
            if v is None:
                st.pop(k, None)
            else:
                st[k] = v
    P.update(name, fn)
    bus.publish(name, {"type": "status", "stage": key, **{k: v for k, v in fields.items() if v is not None}})


async def run_stage(name: str, key: str, params=None) -> dict:
    if key not in STAGE_IMPL:
        raise StageError("unknown stage")
    if (name, key) in JOBS:
        raise StageError("stage is already running")
    job = Job(project=name, key=key)
    JOBS[(name, key)] = job
    ctx = make_ctx(name, key, params)
    ctx.job = job
    commands, fn, outputs = STAGE_IMPL[key]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    started = time.time()
    # history + previous content for diff
    prev = None
    if outputs:
        primary = ctx.folder / outputs[0]
        if primary.exists():
            prev = set(read_lines(primary))
            hist = ctx.folder / "history"
            hist.mkdir(exist_ok=True)
            for o in outputs:
                if (ctx.folder / o).exists():
                    shutil.copy2(ctx.folder / o, hist / f"{ts}_{o}")
    (ctx.folder / "run.log").write_text(f"# run started {P.now()}\n")
    _set_stage(name, key, status="running", started_at=P.now(), message=None)
    result: dict = {}
    status, message = "done", ""
    try:
        result = await fn(ctx) or {}
        message = result.get("summary", "")
    except StageSkip as e:
        status, message = "skipped", str(e)
    except ToolMissing as e:
        status, message = "missing", f"Tool not installed: {e.tool}"
    except Stopped:
        status, message = "stopped", "Stopped by user"
    except StageError as e:
        status, message = "error", str(e)
    except Exception as e:  # unexpected bug: keep the app alive
        status, message = "error", f"{type(e).__name__}: {e}"
    finally:
        JOBS.pop((name, key), None)
    new_count = None
    if status == "done" and outputs:
        cur = read_lines(ctx.folder / outputs[0])
        if prev is not None:
            new = [l for l in cur if l not in prev]
            write_lines(ctx.folder / "new_since_last.txt", new)
            new_count = len(new)
        else:
            (ctx.folder / "new_since_last.txt").unlink(missing_ok=True)
            new_count = 0
    if message:
        ctx.log(f"[reconhive] {status}: {message}")
    dur = round(time.time() - started, 1)
    fields = dict(status=status, message=message, last_run=P.now(), duration_s=dur)
    if status == "done":
        fields["count"] = result.get("count", 0)
        fields["new"] = new_count if new_count is not None else 0
        if "filtered" in result:
            fields["filtered"] = result["filtered"]
        if "counts" in result:
            fields["counts"] = result["counts"]
    if key == "content" and params and params.get("target"):
        fields["target"] = params["target"]
    _set_stage(name, key, **fields)
    P.log_activity(name, f"stage {key}: {status} in {dur}s {('- ' + message) if message else ''}")
    return {"status": status, "message": message, **result}


def start_stage(name: str, key: str, params=None):
    """Fire-and-forget: run a stage in the background."""
    if (name, key) in JOBS:
        raise StageError("stage is already running")
    if key not in STAGE_IMPL:
        raise StageError("unknown stage")
    return asyncio.create_task(run_stage(name, key, params))


async def run_all(name: str):
    state = RUN_ALL_JOBS.setdefault(name, {"cancel": False, "current": None})
    state["cancel"] = False
    bus.publish(name, {"type": "run_all", "state": "started"})
    try:
        for key in RUN_ALL_ORDER:
            if state["cancel"]:
                break
            state["current"] = key
            res = await run_stage(name, key)
            if res["status"] in ("error", "stopped"):
                break
    finally:
        RUN_ALL_JOBS.pop(name, None)
        bus.publish(name, {"type": "run_all", "state": "finished"})


def start_run_all(name: str):
    if name in RUN_ALL_JOBS:
        raise StageError("Run all is already running")
    if any(p == name for (p, _) in JOBS):
        raise StageError("another stage is running; wait or stop it first")
    RUN_ALL_JOBS[name] = {"cancel": False, "current": None}
    return asyncio.create_task(run_all(name))


async def stop(name: str, key: str | None = None):
    if key is None:
        if name in RUN_ALL_JOBS:
            RUN_ALL_JOBS[name]["cancel"] = True
        for (p, k), job in list(JOBS.items()):
            if p == name:
                await stop_job(job)
        return
    job = JOBS.get((name, key))
    if job:
        await stop_job(job)
