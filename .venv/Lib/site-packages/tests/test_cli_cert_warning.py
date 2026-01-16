from click.testing import CliRunner
from all_in_one_cyber.cli import main


def test_passive_cert_warning(monkeypatch):
    runner = CliRunner()

    def fake_gather(target):
        return {
            "target": target,
            "resolved_ips": ["1.2.3.4"],
            "http": {"status_code": 200, "headers": {}},
            "ssl": {"days_until_expiry": 5, "issuer_cn": "CA", "subject_cn": "example.com", "not_before": None, "not_after": None, "subject_alt_names": []},
        }

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", fake_gather, raising=True)

    result = runner.invoke(main, ["passive", "example.com", "--cert-details", "--warn-days", "10"])
    assert result.exit_code == 2
    assert "WARNING" in result.output


def test_passive_no_warning(monkeypatch):
    runner = CliRunner()

    def fake_gather(target):
        return {
            "target": target,
            "resolved_ips": ["1.2.3.4"],
            "http": {"status_code": 200, "headers": {}},
            "ssl": {"days_until_expiry": 90, "issuer_cn": "CA", "subject_cn": "example.com", "not_before": None, "not_after": None, "subject_alt_names": []},
        }

    monkeypatch.setattr("all_in_one_cyber.passive.gather_passive", fake_gather, raising=True)

    result = runner.invoke(main, ["passive", "example.com", "--cert-details", "--warn-days", "30"])
    assert result.exit_code == 0
    assert "WARNING" not in result.output
