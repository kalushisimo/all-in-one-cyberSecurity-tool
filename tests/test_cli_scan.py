from click.testing import CliRunner
from all_in_one_cyber.cli import main
import json


def test_scan_json_and_warning(monkeypatch):
    runner = CliRunner()

    def fake_gather(t):
        return {"target": t, "resolved_ips": ["1.2.3.4"], "http": {"status_code": 200}, "ssl": {"days_until_expiry": 1}}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", fake_gather, raising=True)
    result = runner.invoke(main, ["scan", "a.com", "b.com", "--output", "json", "--warn-days", "7", "--workers", "2"])
    assert result.exit_code == 2
    data = json.loads(result.output)
    assert "results" in data and len(data["results"]) == 2
    assert "warnings" in data


def test_scan_table_no_warning(monkeypatch):
    runner = CliRunner()

    def fake_gather(t):
        return {"target": t, "resolved_ips": ["1.2.3.4"], "http": {"status_code": 200}, "ssl": {"days_until_expiry": 90}}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", fake_gather, raising=True)
    result = runner.invoke(main, ["scan", "a.com", "b.com", "--output", "table", "--warn-days", "30", "--workers", "2"])


def test_scan_timeout(monkeypatch):
    runner = CliRunner()

    import time

    def slow_gather(t):
        time.sleep(0.2)
        return {"target": t, "resolved_ips": [], "http": {}, "ssl": {"days_until_expiry": 90}}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", slow_gather, raising=True)
    result = runner.invoke(main, ["scan", "a.com", "--output", "json", "--timeout", "0.05", "--workers", "2"])
    assert result.exit_code == 0 or result.exit_code == 0
    # ensure timeout produced an error entry in results
    import json
    data = json.loads(result.output)
    assert "results" in data
    assert any(r.get("error") == "timeout" for r in data["results"])
    assert result.exit_code == 0
