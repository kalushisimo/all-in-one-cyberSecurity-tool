import json
import os
from click.testing import CliRunner
from all_in_one_cyber.cli import main


def test_config_timeout_applied(monkeypatch, tmp_path):
    # write a temporary config file with a tiny timeout
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps({"timeout": 0.01}))

    monkeypatch.setenv("ALLINONE_CONFIG", str(cfg_path))

    # slow gather to trigger timeout
    import time

    def slow_gather(t):
        time.sleep(0.1)
        return {"target": t, "resolved_ips": [], "http": {}, "ssl": {"days_until_expiry": 90}}

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", slow_gather, raising=True)

    runner = CliRunner()
    result = runner.invoke(main, ["scan", "a.com", "--output", "json"])  # no --timeout provided
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "results" in data
    assert any(r.get("error") == "timeout" for r in data["results"])
