"""ReconHive FastAPI server."""
from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import shutil
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, UploadFile, File, Form, HTTPException
from fastapi.responses import (HTMLResponse, JSONResponse, Response, StreamingResponse,
                               FileResponse, RedirectResponse, PlainTextResponse)
from fastapi.staticfiles import StaticFiles

from . import projects as P
from . import stages as S
from . import notes as N
from . import tools as T
from .config import STATIC_DIR, ROOT, load_settings, save_settings, load_keywords
from .events import bus
from .runner import JOBS, Job, StageError, run_process, stop_all, parse_extra_flags
from .scope import Scope, split_lines

TOKEN = os.environ.get("RECONHIVE_TOKEN") or secrets.token_urlsafe(24)
PORT = int(os.environ.get("RECONHIVE_PORT", "8080"))
TESTING = os.environ.get("RECONHIVE_TESTING") == "1"
COOKIE = "rh_token"


@asynccontextmanager
async def lifespan(app):
    # stages marked running in project.json from a previous crash are reset
    for pr in P.list_projects():
        try:
            def fix(data):
                for st in data.get("stages", {}).values():
                    if st.get("status") == "running":
                        st["status"] = "error"
                        st["message"] = "server stopped while this stage was running"
            P.update(pr["name"], fix)
        except Exception:
            pass
    T.check(refresh=True)
    yield
    await stop_all()


app = FastAPI(title="ReconHive", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


# --------------------------------------------------------------- security --
def _allowed_hosts():
    hs = {f"127.0.0.1:{PORT}", f"localhost:{PORT}", "127.0.0.1", "localhost", f"[::1]:{PORT}"}
    if TESTING:
        hs.add("testserver")
    return hs


@app.middleware("http")
async def guard(request: Request, call_next):
    host = request.headers.get("host", "")
    if host not in _allowed_hosts():
        return PlainTextResponse("Forbidden host (ReconHive only answers on 127.0.0.1/localhost)", 403)
    path = request.url.path
    if path == "/" and request.query_params.get("token"):
        if secrets.compare_digest(request.query_params["token"], TOKEN):
            r = RedirectResponse("/", 302)
            r.set_cookie(COOKIE, TOKEN, httponly=True, samesite="strict")
            return r
        return PlainTextResponse("Bad token", 403)
    if path.startswith("/static/") or path == "/favicon.ico":
        return await call_next(request)
    if not secrets.compare_digest(request.cookies.get(COOKIE, ""), TOKEN):
        if path == "/":
            return HTMLResponse(LOCKED_PAGE, 401)
        return JSONResponse({"detail": "missing or bad session token; open the link printed by run.sh"}, 401)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and origin.split("://", 1)[-1] not in _allowed_hosts():
            return JSONResponse({"detail": "cross-origin request refused"}, 403)
    return await call_next(request)


LOCKED_PAGE = """<!doctype html><meta charset=utf-8><title>ReconHive</title>
<body style="font-family:sans-serif;background:#0f1115;color:#ddd;padding:3em">
<h2>ReconHive is locked</h2><p>Open the link that <code>./run.sh</code> printed in your terminal
(it contains a one-time session token).</p></body>"""


@app.exception_handler(P.ProjectError)
async def project_error(request, exc: P.ProjectError):
    return JSONResponse({"detail": str(exc)}, exc.status)


@app.exception_handler(StageError)
async def stage_error(request, exc: StageError):
    return JSONResponse({"detail": str(exc)}, 400)


# ------------------------------------------------------------------ pages --
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse((STATIC_DIR / "index.html").read_text())


@app.get("/favicon.ico")
async def favicon():
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


# ------------------------------------------------------------------ meta ----
@app.get("/api/health")
async def health(refresh: int = 0):
    tools = await asyncio.to_thread(T.check, bool(refresh))
    return {"ok": True, "tools": tools, "stages": [
        {"id": i, "key": k, "folder": f, "title": t, "tools": S.STAGE_TOOLS[k]} for i, k, f, t in P.STAGES]}


@app.get("/api/settings")
async def get_settings():
    return load_settings()


@app.put("/api/settings")
async def put_settings(body: dict):
    try:
        return save_settings(body)
    except (TypeError, ValueError) as e:
        raise HTTPException(400, f"bad setting value: {e}")


@app.get("/api/keywords")
async def keywords():
    return load_keywords()


@app.post("/api/nuclei/update-templates")
async def nuclei_update():
    nuc = T.path_of("nuclei")
    if not nuc:
        raise HTTPException(400, "nuclei is not installed")
    if ("_global", "nuclei-update") in JOBS:
        raise HTTPException(409, "already updating")
    job = Job(project="_global", key="nuclei-update")
    JOBS[("_global", "nuclei-update")] = job

    async def go():
        try:
            await run_process(job, [nuc, "-update-templates"], "_global", "nuclei-update")
        except Exception as e:
            bus.publish("_global", {"type": "log", "stage": "nuclei-update", "line": str(e)})
        finally:
            JOBS.pop(("_global", "nuclei-update"), None)
            bus.publish("_global", {"type": "status", "stage": "nuclei-update", "status": "done"})
    asyncio.create_task(go())
    return {"started": True}


# --------------------------------------------------------------- projects --
@app.get("/api/projects")
async def list_projects():
    return P.list_projects()


@app.post("/api/projects")
async def create_project(body: dict):
    sc = Scope.from_lists(body.get("in_scope", ""), body.get("out_scope", ""))
    if sc.errors:
        raise HTTPException(400, {"message": "some scope lines could not be parsed", "errors": sc.errors})
    return P.create(body)


@app.post("/api/scope/preview")
async def scope_preview(body: dict):
    sc = Scope.from_lists(body.get("in_scope", ""), body.get("out_scope", ""),
                          bool(body.get("treat_root_as_wildcard")))
    s = sc.summary()
    s["seeds"] = {"subfinder": sc.subfinder_roots(), "httpx_hosts": sc.direct_hosts(),
                  "httpx_urls": sc.direct_urls(), "ips": sc.ip_targets()}
    return s


@app.post("/api/projects/import")
async def import_project(file: UploadFile = File(...), mode: str = Form("")):
    limit = load_settings()["max_import_mb"] * 1024 * 1024
    with tempfile.TemporaryFile() as tmp:
        size = 0
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, "upload is larger than max_import_mb")
            tmp.write(chunk)
        tmp.seek(0)
        data = await asyncio.to_thread(P.import_zip, tmp, mode)
    return data


def _project_view(name: str) -> dict:
    data = P.load(name)
    sc = Scope.from_project(data)
    data["scope_parsed"] = sc.summary()
    data["running"] = [k for (p, k) in JOBS if p == name]
    data["run_all"] = name in S.RUN_ALL_JOBS
    return data


@app.get("/api/projects/{name}")
async def get_project(name: str):
    return _project_view(name)


@app.patch("/api/projects/{name}")
async def patch_project(name: str, body: dict):
    if "scope" in body:
        s = body["scope"]
        sc = Scope.from_lists(s.get("in", ""), s.get("out", ""))
        if sc.errors:
            raise HTTPException(400, {"message": "some scope lines could not be parsed", "errors": sc.errors})
        if not split_lines(s.get("in", "")):
            raise HTTPException(400, "in-scope cannot be empty")
    if "settings" in body and "extra_flags" in body["settings"]:
        for tool, flags in (body["settings"]["extra_flags"] or {}).items():
            parse_extra_flags(flags)

    def fn(data):
        for k in ("description", "platform", "program_url"):
            if k in body:
                data[k] = str(body[k])
        if "scope" in body:
            s = body["scope"]
            data["scope"]["in"] = split_lines(s.get("in", ""))
            data["scope"]["out"] = split_lines(s.get("out", ""))
            if "treat_root_as_wildcard" in s:
                data["scope"]["treat_root_as_wildcard"] = bool(s["treat_root_as_wildcard"])
        if "settings" in body:
            st = body["settings"]
            ds = data.setdefault("settings", {})
            if "headers" in st:
                ds["headers"] = P.parse_headers(st["headers"])
            if "rate_limit" in st:
                ds["rate_limit"] = max(1, int(st["rate_limit"]))
            if "port_scan_allowed" in st:
                ds["port_scan_allowed"] = bool(st["port_scan_allowed"])
            if "extra_flags" in st:
                ds.setdefault("extra_flags", {}).update({k: str(v) for k, v in st["extra_flags"].items()})
    P.update(name, fn)
    P.log_activity(name, "project settings updated: " + ", ".join(body.keys()))
    return _project_view(name)


@app.delete("/api/projects/{name}")
async def delete_project(name: str, confirm: str = ""):
    if confirm != name:
        raise HTTPException(400, "type the project name to confirm")
    await S.stop(name)
    P.delete(name)
    return {"deleted": name}


@app.get("/api/projects/{name}/export")
async def export_project(name: str, exclude_large: int = 0, strip_headers: int = 0):
    blob = await asyncio.to_thread(P.export_zip, name, bool(exclude_large), bool(strip_headers))
    from datetime import datetime
    fname = f"{name}_{datetime.now().strftime('%Y%m%d-%H%M')}.zip"
    return Response(blob, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.post("/api/projects/{name}/scope/test")
async def scope_test(name: str, body: dict):
    sc = Scope.from_project(P.load(name))
    return sc.check(str(body.get("target", "")))


# ----------------------------------------------------------------- stages --
def _stage_key(key: str) -> str:
    if key not in P.STAGE_BY_KEY:
        raise HTTPException(404, "unknown stage")
    return key


@app.get("/api/projects/{name}/stages/{key}/command")
async def stage_command(name: str, key: str, target: str = ""):
    _stage_key(key)
    return {"commands": S.preview(name, key, {"target": target} if target else None)}


@app.post("/api/projects/{name}/stages/{key}/run")
async def stage_run(name: str, key: str, body: dict | None = None):
    _stage_key(key)
    P.load(name)
    if name in S.RUN_ALL_JOBS:
        raise HTTPException(409, "Run all is in progress")
    S.start_stage(name, key, body or None)
    return {"started": key}


@app.post("/api/projects/{name}/stages/{key}/stop")
async def stage_stop(name: str, key: str):
    _stage_key(key)
    await S.stop(name, key)
    return {"stopping": key}


@app.post("/api/projects/{name}/run-all")
async def run_all(name: str):
    P.load(name)
    S.start_run_all(name)
    return {"started": True}


@app.post("/api/projects/{name}/stop-all")
async def stop_all_route(name: str):
    await S.stop(name)
    for (p, k), job in list(JOBS.items()):
        if p == name:
            from .runner import stop_job
            await stop_job(job)
    return {"stopping": True}


@app.get("/api/projects/{name}/stages/{key}/files")
async def stage_files(name: str, key: str):
    _stage_key(key)
    folder = P.project_dir(name) / P.STAGE_BY_KEY[key][2]
    out = []
    if folder.exists():
        for f in sorted(folder.rglob("*")):
            if f.is_file() and not f.is_symlink():
                out.append({"path": f.relative_to(P.project_dir(name)).as_posix(), "size": f.stat().st_size,
                            "name": f.relative_to(folder).as_posix()})
    return out


@app.get("/api/projects/{name}/output")
async def output(name: str, path: str, offset: int = 0, limit: int = 500, q: str = ""):
    base = P.project_dir(name)
    p = P.safe_join(base, path)
    if not p.is_file():
        raise HTTPException(404, "file not found")
    limit = max(1, min(limit, 5000))

    def read():
        total, matched, lines = 0, 0, []
        ql = q.lower()
        with open(p, errors="replace") as f:
            for line in f:
                total += 1
                line = line.rstrip("\n")
                if ql and ql not in line.lower():
                    continue
                if matched >= offset and len(lines) < limit:
                    lines.append(line[:4000])
                matched += 1
        return {"path": path, "total": total, "matched": matched, "offset": offset, "lines": lines}
    return await asyncio.to_thread(read)


@app.get("/api/projects/{name}/raw")
async def raw(name: str, path: str):
    p = P.safe_join(P.project_dir(name), path)
    if not p.is_file():
        raise HTTPException(404, "file not found")
    return FileResponse(p, media_type="text/plain", filename=p.name)


@app.get("/api/projects/{name}/live_hosts")
async def live_hosts(name: str):
    base = P.project_dir(name)
    data = P.load(name)
    triage = data.get("triage", {})
    new = set(S.read_lines(base / "02_live_hosts" / "new_since_last.txt"))
    rows = []
    for line in S.read_lines(base / "02_live_hosts" / "live_hosts.json")[:10000]:
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = o.get("url", "")
        t = triage.get(url, {})
        rows.append({
            "url": url, "status": o.get("status_code") or o.get("status-code"), "title": o.get("title", ""),
            "tech": o.get("tech") or o.get("technologies") or [], "server": o.get("webserver", ""),
            "length": o.get("content_length") or o.get("content-length"), "ip": o.get("host_ip") or o.get("host", ""),
            "cname": o.get("cname") or [], "tested": bool(t.get("tested")), "note": t.get("note", ""),
            "new": url in new,
        })
    return rows


@app.get("/api/projects/{name}/nuclei")
async def nuclei_rows(name: str):
    base = P.project_dir(name)
    rows = []
    for line in S.read_lines(base / "06_nuclei" / "nuclei.jsonl")[:10000]:
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = o.get("info", {})
        rows.append({"severity": info.get("severity", ""), "template": o.get("template-id", ""),
                     "name": info.get("name", ""), "type": o.get("type", ""), "host": o.get("host", ""),
                     "matched": o.get("matched-at", ""), "extracted": o.get("extracted-results") or [],
                     "description": info.get("description", "")})
    return rows


@app.patch("/api/projects/{name}/triage")
async def patch_triage(name: str, body: dict):
    url = str(body.get("url", ""))
    if not url:
        raise HTTPException(400, "url required")

    def fn(data):
        t = data.setdefault("triage", {}).setdefault(url, {})
        if "tested" in body:
            t["tested"] = bool(body["tested"])
        if "note" in body:
            t["note"] = str(body["note"])[:1000]
    P.update(name, fn)
    return {"ok": True}


# ----------------------------------------------------------------- notes ---
@app.get("/api/projects/{name}/notes/{key}")
async def get_note(name: str, key: str):
    return N.read_note(name, key)


@app.put("/api/projects/{name}/notes/{key}")
async def put_note(name: str, key: str, body: dict):
    return N.save_my_notes(name, key, str(body.get("my_notes", "")))


@app.get("/api/projects/{name}/prompt/{key}")
async def get_prompt(name: str, key: str, finding: int | None = None):
    return {"prompt": N.build_prompt(name, key, finding), "cwd": str(ROOT)}


@app.post("/api/projects/{name}/claude/{key}")
async def claude_run(name: str, key: str, finding: int | None = None):
    P.load(name)
    if not load_settings()["claude_run_enabled"]:
        raise HTTPException(400, "Run with Claude is off. Turn it on in Settings.")
    if not T.path_of("claude"):
        raise HTTPException(400, "claude CLI not found on PATH")
    if any(p == name and k.startswith("claude:") for (p, k) in JOBS):
        raise HTTPException(409, "a Claude run is already in progress")
    asyncio.create_task(N.run_claude(name, key, finding))
    return {"started": True}


@app.post("/api/projects/{name}/claude-stop")
async def claude_stop(name: str):
    from .runner import stop_job
    for (p, k), job in list(JOBS.items()):
        if p == name and k.startswith("claude:"):
            await stop_job(job)
    return {"stopping": True}


# --------------------------------------------------------------- findings --
@app.get("/api/projects/{name}/findings")
async def list_findings(name: str):
    return P.load(name).get("findings", [])


@app.post("/api/projects/{name}/findings")
async def new_finding(name: str, body: dict):
    return P.create_finding(name, body)


@app.get("/api/projects/{name}/findings/{fid}")
async def get_finding(name: str, fid: int):
    f = P.get_finding(name, fid)
    d = P.finding_dir(name, f)
    body = (d / "finding.md").read_text(errors="replace") if (d / "finding.md").exists() else ""
    att = []
    if (d / "attachments").exists():
        att = [{"name": a.name, "size": a.stat().st_size} for a in sorted((d / "attachments").iterdir()) if a.is_file()]
    return {**f, "body": body, "attachments": att,
            "path": (d / "finding.md").relative_to(ROOT).as_posix() if ROOT in d.parents else str(d)}


@app.patch("/api/projects/{name}/findings/{fid}")
async def patch_finding(name: str, fid: int, body: dict):
    return P.update_finding(name, fid, body)


@app.delete("/api/projects/{name}/findings/{fid}")
async def del_finding(name: str, fid: int):
    P.delete_finding(name, fid)
    return {"deleted": fid}


_SAFE_FILE = re.compile(r"[^A-Za-z0-9._-]+")


@app.post("/api/projects/{name}/findings/{fid}/attachments")
async def upload_attachment(name: str, fid: int, file: UploadFile = File(...)):
    f = P.get_finding(name, fid)
    d = P.finding_dir(name, f) / "attachments"
    d.mkdir(parents=True, exist_ok=True)
    fname = _SAFE_FILE.sub("_", Path(file.filename or "file").name).lstrip(".") or "file"
    dest = P.safe_join(d, fname)
    size = 0
    with open(dest, "wb") as out:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > 200 * 1024 * 1024:
                out.close()
                dest.unlink(missing_ok=True)
                raise HTTPException(413, "attachment over 200 MB")
            out.write(chunk)
    return {"name": fname, "size": size}


@app.get("/api/projects/{name}/findings/{fid}/attachments/{fname}")
async def get_attachment(name: str, fid: int, fname: str):
    f = P.get_finding(name, fid)
    p = P.safe_join(P.finding_dir(name, f) / "attachments", fname)
    if not p.is_file():
        raise HTTPException(404, "not found")
    # always download, never render (attachments may be attacker HTML)
    return FileResponse(p, filename=p.name, media_type="application/octet-stream")


# ----------------------------------------------------------------- search --
@app.get("/api/projects/{name}/search")
async def search(name: str, q: str, limit: int = 500):
    if len(q) < 2:
        raise HTTPException(400, "query too short")
    base = P.project_dir(name)
    ql = q.lower()

    def go():
        hits = []
        for f in sorted(base.rglob("*")):
            if not f.is_file() or f.is_symlink() or "history" in f.parts:
                continue
            if f.suffix not in (".txt", ".json", ".jsonl", ".md", ".log"):
                continue
            try:
                with open(f, errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if ql in line.lower():
                            hits.append({"file": f.relative_to(base).as_posix(), "line": i, "text": line.rstrip("\n")[:500]})
                            if len(hits) >= limit:
                                return hits
            except OSError:
                continue
        return hits
    return await asyncio.to_thread(go)


@app.get("/api/projects/{name}/activity")
async def activity(name: str):
    p = P.project_dir(name) / "logs" / "activity.log"
    lines = S.read_lines(p)
    return lines[-300:][::-1]


# ----------------------------------------------------------------- events --
@app.get("/api/events/{channel}")
async def events(channel: str, request: Request):
    if channel != "_global":
        P.load(channel)
    q = bus.subscribe(channel)

    async def gen():
        mtimes = N.note_mtimes(channel) if channel != "_global" else {}
        yield f"event: hello\ndata: {json.dumps({'running': [k for (p, k) in JOBS if p == channel]})}\n\n"
        idle = 0.0
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=1.0)
                    yield f"data: {json.dumps(ev)}\n\n"
                    # drain bursts quickly
                    for _ in range(200):
                        if q.empty():
                            break
                        yield f"data: {json.dumps(q.get_nowait())}\n\n"
                    idle = 0
                except asyncio.TimeoutError:
                    idle += 1
                if channel != "_global":
                    cur = N.note_mtimes(channel)
                    for fname, mt in cur.items():
                        if mtimes.get(fname) != mt:
                            yield f"data: {json.dumps({'type': 'note_changed', 'file': fname})}\n\n"
                    mtimes = cur
                if idle >= 15:
                    idle = 0
                    yield ": keepalive\n\n"
        finally:
            bus.unsubscribe(channel, q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
