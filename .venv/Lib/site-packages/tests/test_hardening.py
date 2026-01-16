from all_in_one_cyber import hardening


def test_ssh_snippet_contains_disable_root():
    s = hardening.ssh_hardening_snippet()
    assert any("PermitRootLogin" in line for line in s["snippet"]) or "PermitRootLogin" in s["explanation"]


def test_nginx_snippet():
    s = hardening.nginx_rate_limit_snippet()
    assert "limit_req_zone" in s or "limit_req" in s
