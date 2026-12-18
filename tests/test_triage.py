from app.triage import triage, is_static

KW = {
    "interesting": ["admin", ".env"],
    "api_markers": ["/api/"],
    "bug_classes": {"idor": ["id"], "ssrf_redirect": ["url", "next"]},
}


def test_triage_buckets():
    urls = [
        "https://a.com/api/users?id=1",
        "https://a.com/api/users?id=2",          # same host+path+params: deduped
        "https://a.com/login?next=/home",
        "https://a.com/static/app.js",
        "https://a.com/admin/",
        "https://a.com/.env",
    ]
    r = triage(urls, KW)
    assert r["params.txt"] == ["https://a.com/api/users?id=1", "https://a.com/login?next=/home"]
    assert r["js_files.txt"] == ["https://a.com/static/app.js"]
    assert "https://a.com/api/users?id=1" in r["api_endpoints.txt"]
    assert set(r["interesting.txt"]) == {"https://a.com/admin/", "https://a.com/.env"}
    assert "1\tid" in r["param_names.txt"]
    joined = "\n".join(r["by_bug_class.txt"])
    assert "[id] https://a.com/api/users?id=1" in joined
    assert "[next] https://a.com/login?next=/home" in joined


def test_static():
    assert is_static("https://a.com/x.PNG?v=1", {"png"})
    assert not is_static("https://a.com/x.php", {"png"})
