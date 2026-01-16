import time
import types

from all_in_one_cyber.monitor import LogMonitor


def test_monitor_bans_on_threshold(monkeypatch):
    # fake execute function that records calls
    calls = []

    def fake_exec(cmd, execute):
        calls.append((cmd, execute))
        return {"applied": execute, "command": cmd}

    lm = LogMonitor(pattern=r"(?P<ip>\d+\.\d+\.\d+\.\d+)", threshold=3, window_seconds=10, ban_duration=60, apply=False, force=False, execute_fn=fake_exec)

    lines = [
        "Failed login from 1.2.3.4",
        "Failed login from 1.2.3.4",
        "Failed login from 1.2.3.4",
    ]

    results = list(lm.run(lines))
    assert len(results) == 1
    assert len(calls) == 1
    assert "1.2.3.4" in calls[0][0]
