import os
import types

from all_in_one_cyber import remediation


def test_generate_firewall_command_windows():
    cmd = remediation.generate_firewall_command("1.2.3.4", action="block", platform_hint="Windows")
    assert "netsh" in cmd.lower()


def test_generate_firewall_command_linux():
    cmd = remediation.generate_firewall_command("1.2.3.4", action="block", platform_hint="Linux")
    assert "iptables" in cmd.lower() or "# block" in cmd.lower()


def test_execute_firewall_command_dry_run():
    res = remediation.execute_firewall_command("echo hello", execute=False)
    assert res["applied"] is False


def test_execute_firewall_command_exec(monkeypatch):
    # Mock subprocess.run to avoid actual system changes
    class FakeCompleted:
        def __init__(self):
            self.returncode = 0
            self.stdout = "ok"
            self.stderr = ""


    def fake_run(cmd, shell, capture_output, text, check):
        return FakeCompleted()

    monkeypatch.setattr(remediation, "subprocess", types.SimpleNamespace(run=fake_run))
    res = remediation.execute_firewall_command("echo hi", execute=True)
    assert res["applied"] is True
    assert res["returncode"] == 0


def test_send_webhook_alert(monkeypatch):
    # Mock urllib.request.urlopen
    class FakeResp:
        def __init__(self):
            self._code = 200

        def getcode(self):
            return self._code

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def fake_urlopen(req, timeout):
        return FakeResp()

    import importlib
    urllib = importlib.import_module("urllib.request")
    monkeypatch.setattr(urllib, "urlopen", fake_urlopen)
    ok = remediation.send_webhook_alert("http://example.local/hook", {"a": 1})
    assert ok is True


def test_send_to_soar(monkeypatch):
    class FakeResp:
        def __init__(self):
            self._code = 201

        def getcode(self):
            return self._code

        def read(self):
            return b"{}"

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def fake_urlopen(req, timeout):
        return FakeResp()

    import importlib
    urllib = importlib.import_module("urllib.request")
    monkeypatch.setattr(urllib, "urlopen", fake_urlopen)
    resp = remediation.send_to_soar("https://soar.example/api", "token", {"e": 1})
    assert resp.get("ok") is True
