from click.testing import CliRunner
from all_in_one_cyber.cli import main
import json


def test_retry_only_for_configured_error(monkeypatch):
    runner = CliRunner()
    calls = {"count": 0}

    def flaky(t):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"target": t, "error": "transient"}
        return {"target": t, "resolved_ips": ["1.2.3.4"], "http": {"status_code": 200}, "ssl": {"days_until_expiry": 90}}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", flaky, raising=True)
    # only retry on 'transient'
    result = runner.invoke(main, ["scan", "a.com", "--output", "json", "--retries", "1", "--backoff", "0", "--retryable-errors", "transient"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["results"][0].get("error") is None


def test_do_not_retry_on_nonconfigured_error(monkeypatch):
    runner = CliRunner()

    def flaky(t):
        return {"target": t, "error": "fatal"}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", flaky, raising=True)
    result = runner.invoke(main, ["scan", "a.com", "--output", "json", "--retries", "2", "--backoff", "0", "--retryable-errors", "transient"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["results"][0].get("error") == "fatal"
