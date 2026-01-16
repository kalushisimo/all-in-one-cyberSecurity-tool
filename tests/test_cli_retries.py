from click.testing import CliRunner
from all_in_one_cyber.cli import main
import json


def test_success_after_retry(monkeypatch):
    runner = CliRunner()
    calls = {"count": 0}

    def flaky(t):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"target": t, "error": "timeout"}
        return {"target": t, "resolved_ips": ["1.2.3.4"], "http": {"status_code": 200}, "ssl": {"days_until_expiry": 90}}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", flaky, raising=True)
    result = runner.invoke(main, ["scan", "a.com", "--output", "json", "--retries", "1", "--backoff", "0"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["results"][0].get("error") is None


def test_retries_exhausted(monkeypatch):
    runner = CliRunner()

    def always_fail(t):
        return {"target": t, "error": "network"}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", always_fail, raising=True)
    result = runner.invoke(main, ["scan", "a.com", "--output", "json", "--retries", "2", "--backoff", "0"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["results"][0].get("error") == "network"
