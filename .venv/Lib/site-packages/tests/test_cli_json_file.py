from click.testing import CliRunner
from all_in_one_cyber.cli import main
import json


def test_json_file_written(monkeypatch, tmp_path):
    runner = CliRunner()
    out_file = tmp_path / "out.json"

    def fake_gather(target):
        return {
            "target": target,
            "resolved_ips": ["1.2.3.4"],
            "http": {"status_code": 200, "headers": {}},
            "ssl": {"days_until_expiry": 90, "issuer_cn": "CA", "subject_cn": "example.com", "not_before": None, "not_after": None, "subject_alt_names": []},
        }

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", fake_gather, raising=True)
    result = runner.invoke(main, ["passive", "example.com", "--cert-details", "--json-file", str(out_file), "--output", "json"])
    assert result.exit_code == 0
    data = json.loads(out_file.read_text())
    assert data["target"] == "example.com"
