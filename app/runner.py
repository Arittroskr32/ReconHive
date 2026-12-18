"""Runs external tools as subprocesses, streams output, supports Stop."""
from __future__ import annotations

import asyncio
import os
import re
import shlex
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path

from .config import ROOT
from .events import bus

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r")

# flags that would move output files or replace the input list: locked
LOCKED_FLAGS = {"-o", "-output", "--o", "--output", "-of", "-oJ", "-oA", "-l", "-list",
                "-dL", "-json", "-jsonl", "-j", "-config", "--config"}


class Stopped(Exception):
    pass


class StageSkip(Exception):
    pass


class StageError(Exception):
    pass


@dataclass
class Job:
    project: str
    key: str
    proc: asyncio.subprocess.Process | None = None
    stopped: bool = False
    started: float = field(default_factory=time.time)
    task: asyncio.Task | None = None


JOBS: dict[tuple[str, str], Job] = {}


def is_running(project: str, key: str) -> bool:
    return (project, key) in JOBS


def running_keys(project: str) -> list[str]:
    return [k for (p, k) in JOBS if p == project]


def parse_extra_flags(text: str) -> list[str]:
    try:
        toks = shlex.split(text or "")
    except ValueError as e:
        raise StageError(f"could not parse extra flags: {e}")
    for t in toks:
        base = t.split("=", 1)[0]
        if base in LOCKED_FLAGS:
            raise StageError(f"flag {base} is locked (ReconHive controls input/output paths)")
    return toks


def display_cmd(argv: list[str]) -> str:
    root = str(ROOT) + os.sep
    parts = []
    for a in argv:
        a = a.replace(root, "")
        parts.append(shlex.quote(a))
    # show tool name, not full path
    if parts:
        parts[0] = os.path.basename(argv[0])
    return " ".join(parts)


async def run_process(job: Job, argv: list[str], channel: str, stage_key: str,
                      log_file: Path | None = None, stdin_file: Path | None = None,
                      cwd: Path | None = None, event_type: str = "log") -> int:
    """Run argv (no shell), stream merged stdout/stderr lines to the bus."""
    if job.stopped:
        raise Stopped()
    stdin = open(stdin_file, "rb") if stdin_file else asyncio.subprocess.DEVNULL
    lf = open(log_file, "a", errors="replace") if log_file else None

    def emit(line: str):
        if lf:
            lf.write(line + "\n")
        bus.publish(channel, {"type": event_type, "stage": stage_key, "line": line})

    emit(f"$ {display_cmd(argv)}")
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdin=stdin, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            cwd=str(cwd or ROOT), start_new_session=True, limit=1024 * 1024,
        )
    except FileNotFoundError:
        emit(f"[reconhive] tool not found: {argv[0]}")
        if lf:
            lf.close()
        return 127
    finally:
        if stdin_file:
            stdin.close()
    job.proc = proc
    try:
        assert proc.stdout
        while True:
            try:
                raw = await proc.stdout.readline()
            except ValueError:
                # line longer than limit: read a chunk instead
                raw = await proc.stdout.read(65536)
            if not raw:
                break
            line = ANSI.sub("", raw.decode(errors="replace")).rstrip("\n")
            emit(line)
        rc = await proc.wait()
        emit(f"[reconhive] exit code {rc}")
    finally:
        job.proc = None
        if lf:
            lf.close()
    if job.stopped:
        raise Stopped()
    return rc


async def stop_job(job: Job):
    job.stopped = True
    proc = job.proc
    if not proc or proc.returncode is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    for _ in range(50):
        if proc.returncode is not None:
            return
        await asyncio.sleep(0.1)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


async def stop_all():
    for job in list(JOBS.values()):
        await stop_job(job)
