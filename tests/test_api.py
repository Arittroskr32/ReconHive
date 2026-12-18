import io
import json
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import tools


@pytest.fixture(scope="module")
def client():
    tools.check(refresh=True)
    with TestClient(app) as c:
        c.cookies.set("rh_token", "testtoken")
        yield c


def wait(client, name, key, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        st = client.get(f"/api/projects/{name}").json()["stages"][key]
        if st.get("status") not in ("running", "pending"):
            return st
        time.sleep(0.1)
    raise AssertionError(f"{key} did not finish: {st}")


def test_auth_and_host():
    with TestClient(app) as c:
        assert c.get("/api/projects").status_code == 401
        assert c.get("/", headers={"host": "evil.com"}).status_code == 403
        r = c.get("/?token=testtoken", follow_redirects=False)
        assert r.status_code == 302 and "rh_token" in r.headers["set-cookie"]
        c.cookies.set("rh_token", "testtoken")
        assert c.post("/api/projects", json={}, headers={"origin": "http://evil.com"}).status_code == 403


def test_full_pipeline(client):
    r = client.post("/api/projects", json={
        "name": "acme", "platform": "HackerOne",
        "in_scope": "*.acme.com\nhttps://shop.acme.io/store", "out_scope": "*.dev.acme.com",
        "headers": "X-Bug-Bounty: me", "port_scan_allowed": True,
    })
    assert r.status_code == 200, r.text
    assert client.post("/api/projects", json={"name": "acme", "in_scope": "a.com"}).status_code == 409
    bad = client.post("/api/projects", json={"name": "bad", "in_scope": "*.a.*"})
    assert bad.status_code == 400

    for key in ["subdomains", "live_hosts", "urls", "url_triage", "ports", "nuclei"]:
        assert client.post(f"/api/projects/acme/stages/{key}/run").status_code == 200
        st = wait(client, "acme", key)
        assert st["status"] == "done", (key, st)

    def lines(path):
        return client.get("/api/projects/acme/output", params={"path": path, "limit": 5000}).json()["lines"]

    subs = lines("01_subdomains/subdomains.txt")
    assert subs == ["api.acme.com", "www.acme.com"]
    assert "x.dev.acme.com" in lines("01_subdomains/_filtered_out.txt")
    # httpx input must never contain out of scope
    assert not any("dev.acme" in l or "evil" in l for l in lines("02_live_hosts/_input.txt"))
    live = lines("02_live_hosts/live_hosts.txt")
    assert "https://shop.acme.io/store" in live and not any("notinscope" in l for l in live)
    urls = lines("03_urls/all_urls.txt")
    assert urls and not any("dev.acme" in u or "other.net" in u or u.endswith(".png") for u in urls)
    assert any("next=" in l for l in lines("04_url_triage/params.txt"))
    ports = lines("05_ports/open_ports.txt")
    assert "api.acme.com:8080" in ports and not any("evil" in p for p in ports)
    nuc = client.get("/api/projects/acme/nuclei").json()
    assert len(nuc) == 2 and all("evil" not in n["matched"] for n in nuc)

    # command preview carries header + rate limit
    cmd = client.get("/api/projects/acme/stages/live_hosts/command").json()["commands"][0]
    assert "X-Bug-Bounty: me" in cmd and "-rl 10" in cmd

    # re-run diff
    client.post("/api/projects/acme/stages/subdomains/run")
    st = wait(client, "acme", "subdomains")
    assert st["new"] == 0
    files = [f["name"] for f in client.get("/api/projects/acme/stages/subdomains/files").json()]
    assert any(f.startswith("history/") for f in files)

    # triage + live hosts view
    client.patch("/api/projects/acme/triage", json={"url": live[0], "tested": True})
    rows = client.get("/api/projects/acme/live_hosts").json()
    assert any(r["tested"] for r in rows)

    # scope tester
    assert client.post("/api/projects/acme/scope/test", json={"target": "a.dev.acme.com"}).json()["in_scope"] is False

    # notes keep claude section
    note = client.get("/api/projects/acme/notes/live_hosts").json()
    assert "## Claude analysis" in note["raw"]
    client.put("/api/projects/acme/notes/live_hosts", json={"my_notes": "check admin"})
    n2 = client.get("/api/projects/acme/notes/live_hosts").json()
    assert n2["my_notes"] == "check admin" and n2["claude"]
    p = client.get("/api/projects/acme/prompt/live_hosts").json()["prompt"]
    assert "projects/" in p or "live_hosts.json" in p
    assert "AUTHORIZED" in p

    # search, findings
    assert client.get("/api/projects/acme/search", params={"q": "next="}).json()
    f = client.post("/api/projects/acme/findings", json={"title": "Open redirect", "host": "www.acme.com"}).json()
    assert client.patch(f"/api/projects/acme/findings/{f['id']}", json={"status": "testing"}).json()["status"] == "testing"
    assert "Steps to reproduce" in client.get(f"/api/projects/acme/findings/{f['id']}").json()["body"]

    # extra flags locked
    r = client.patch("/api/projects/acme", json={"settings": {"extra_flags": {"httpx": "-o /tmp/x"}}})
    assert r.status_code == 400


def test_ports_skipped_when_not_allowed(client):
    client.post("/api/projects", json={"name": "noports", "in_scope": "a.com"})
    client.post("/api/projects/noports/stages/ports/run")
    st = wait(client, "noports", "ports")
    assert st["status"] == "skipped"
    client.post("/api/projects/noports/stages/subdomains/run")
    assert wait(client, "noports", "subdomains")["status"] == "skipped"


def test_stop(client, monkeypatch):
    monkeypatch.setenv("FAKE_SLEEP", "subfinder")
    client.post("/api/projects", json={"name": "stopme", "in_scope": "*.a.com"})
    client.post("/api/projects/stopme/stages/subdomains/run")
    time.sleep(0.8)
    t = time.time()
    client.post("/api/projects/stopme/stages/subdomains/stop")
    st = wait(client, "stopme", "subdomains", timeout=10)
    assert st["status"] == "stopped" and time.time() - t < 6


def test_export_import_roundtrip(client):
    r = client.get("/api/projects/acme/export", params={"strip_headers": 1})
    assert r.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(r.content))
    pj = json.loads(z.read("acme/project.json"))
    assert pj["settings"]["headers"] == {}
    assert client.post("/api/projects/import", files={"file": ("a.zip", r.content)}).status_code == 409
    r2 = client.post("/api/projects/import", files={"file": ("a.zip", r.content)}, data={"mode": "copy"})
    assert r2.status_code == 200 and r2.json()["name"] == "acme-2"
    orig = client.get("/api/projects/acme/output", params={"path": "01_subdomains/subdomains.txt"}).json()["lines"]
    copy = client.get("/api/projects/acme-2/output", params={"path": "01_subdomains/subdomains.txt"}).json()["lines"]
    assert orig == copy


def test_zip_slip_rejected(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("project.json", json.dumps({"name": "slip", "scope": {"in": ["a.com"]}}))
        z.writestr("../evil.txt", "x")
    r = client.post("/api/projects/import", files={"file": ("e.zip", buf.getvalue())})
    assert r.status_code == 400 and "unsafe" in r.json()["detail"]


def test_path_traversal_blocked(client):
    r = client.get("/api/projects/acme/output", params={"path": "../../etc/passwd"})
    assert r.status_code == 400
