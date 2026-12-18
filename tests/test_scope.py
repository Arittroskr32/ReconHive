import pytest
from app.scope import Scope, parse_rule, ScopeError, WILDCARD, DOMAIN, URL_PREFIX, CIDR


def S(i, o=(), root=False):
    return Scope.from_lists(i, o, root)


def test_wildcard_with_out_wildcard():
    s = S(["*.a.com"], ["*.dev.a.com"])
    assert s.is_in("x.a.com")
    assert not s.is_in("y.dev.a.com")
    assert not s.is_in("a.com")  # wildcard does not include apex
    assert s.is_in("https://deep.x.a.com/path?q=1")


def test_root_domain_only():
    s = S(["a.com"])
    assert s.is_in("a.com")
    assert not s.is_in("www.a.com")
    s2 = S(["a.com"], root=True)
    assert s2.is_in("www.a.com")


def test_url_prefix():
    s = S(["https://a.com/api"])
    assert s.is_in("https://a.com/api/x")
    assert s.is_in("https://a.com/api")
    assert not s.is_in("https://a.com/x")
    assert not s.is_in("https://a.com/apix")
    assert not s.is_in("a.com")  # bare host is wider than the rule


def test_unknown_is_out():
    assert not S(["*.a.com"]).is_in("b.com")
    assert not S(["*.a.com"]).is_in("evila.com")


def test_normalisation():
    s = S(["*.a.com"])
    assert s.is_in("X.A.COM.")
    assert s.is_in("https://X.a.com:443/")
    assert s.is_in("x.a.com:8443")


def test_out_wins_and_out_domain_is_exact():
    s = S(["*.a.com"], ["blog.a.com"])
    assert not s.is_in("https://blog.a.com/post")
    assert s.is_in("sub.blog.a.com")


def test_out_url_prefix():
    s = S(["*.a.com"], ["https://app.a.com/admin"])
    assert not s.is_in("https://app.a.com/admin/users")
    assert s.is_in("https://app.a.com/login")


def test_ip_and_cidr():
    s = S(["10.0.0.0/24", "1.2.3.4"], ["10.0.0.5"])
    assert s.is_in("10.0.0.9")
    assert not s.is_in("10.0.0.5")
    assert s.is_in("1.2.3.4:443")
    assert not s.is_in("10.0.1.1")


def test_parse_kinds_and_errors():
    assert parse_rule("*.a.com").kind == WILDCARD
    assert parse_rule("a.com").kind == DOMAIN
    assert parse_rule("https://a.com/v1").kind == URL_PREFIX
    assert parse_rule("a.com/v1").kind == URL_PREFIX
    assert parse_rule("10.0.0.0/8").kind == CIDR
    assert parse_rule("https://*.a.com").kind == WILDCARD
    for bad in ["*.a.*", "a*.com", "*.com*"]:
        with pytest.raises(ScopeError):
            parse_rule(bad)


def test_errors_collected_and_commas():
    s = Scope.from_lists("*.a.com, b.com\n*.x.*", "")
    assert len(s.in_rules) == 2
    assert s.errors and s.errors[0]["line"] == "*.x.*"


def test_seeds():
    s = S(["*.a.com", "b.com", "https://c.com/v1", "1.1.1.1"])
    assert s.subfinder_roots() == ["a.com"]
    assert s.direct_hosts() == ["b.com"]
    assert s.direct_urls() == ["https://c.com/v1"]
    assert s.ip_targets() == ["1.1.1.1"]


def test_filter():
    s = S(["*.a.com"], ["*.dev.a.com"])
    kept, dropped = s.filter(["x.a.com", "q.dev.a.com", "b.com", ""])
    assert kept == ["x.a.com"]
    assert dropped == ["q.dev.a.com", "b.com"]


def test_url_rule_with_port():
    s = S(["http://127.0.0.1:8090/static"])
    assert s.direct_urls() == ["http://127.0.0.1:8090/static"]
    assert s.is_in("http://127.0.0.1:8090/static/app.js")
    assert not s.is_in("http://127.0.0.1:9999/static/app.js")
    s2 = S(["https://a.com:443/x"])
    assert s2.direct_urls() == ["https://a.com/x"]
    assert s2.is_in("https://a.com/x/y")
