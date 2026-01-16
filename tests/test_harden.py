import types
from all_in_one_cyber import remediation


def test_detect_listening_ports_parsing(monkeypatch):
    sample = """
Active Connections
  Proto  Local Address          Foreign Address        State
  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING
  TCP    [::]:80                [::]:0                 LISTEN
"""

    def fake_run(cmd, shell, capture_output, text, check):
        return types.SimpleNamespace(stdout=sample, stderr="", returncode=0)

    monkeypatch.setattr(remediation, "subprocess", types.SimpleNamespace(run=fake_run))
    res = remediation.detect_listening_ports()
    assert any(r["port"] == 22 for r in res)
    assert any(r["port"] == 5432 for r in res)
    assert any(r["port"] == 80 for r in res)


def test_generate_port_restriction_command():
    cmd = remediation.generate_port_restriction_command(22, action="block", platform_hint="linux")
    assert "iptables" in cmd or "sudo" in cmd
