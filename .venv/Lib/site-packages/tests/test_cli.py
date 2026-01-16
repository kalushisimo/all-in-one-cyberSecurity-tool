from click.testing import CliRunner
from all_in_one_cyber.cli import main


def test_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "All-in-One Cybersecurity Tool" in result.output
