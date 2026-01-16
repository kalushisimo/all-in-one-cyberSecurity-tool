import re
import time
from collections import deque, defaultdict
from typing import Callable, Deque, Dict, Iterable, Optional

from .remediation import generate_firewall_command, execute_firewall_command


class LogMonitor:
    """Simple fail2ban-like monitor.

    Tracks recent timestamps per IP and bans when threshold exceeded within a time window.
    """

    def __init__(
        self,
        pattern: str,
        threshold: int = 5,
        window_seconds: int = 60,
        ban_duration: int = 300,
        apply: bool = False,
        force: bool = False,
        execute_fn: Optional[Callable[[str, bool], Dict]] = None,
    ):
        self.regex = re.compile(pattern)
        self.threshold = threshold
        self.window = window_seconds
        self.ban_duration = ban_duration
        self.apply = apply and force
        self.execute_fn = execute_fn or execute_firewall_command

        self._events: Dict[str, Deque[float]] = defaultdict(lambda: deque())
        self._banned: Dict[str, float] = {}  # ip -> expiry_timestamp

    def process_line(self, line: str, now: Optional[float] = None) -> Optional[Dict]:
        now = now or time.time()
        m = self.regex.search(line)
        if not m:
            return None
        ip = m.group("ip") if "ip" in m.groupdict() else m.group(1)
        if not ip:
            return None

        # ignore already banned
        if ip in self._banned and self._banned[ip] > now:
            return None

        dq = self._events[ip]
        dq.append(now)
        # drop older than window
        while dq and dq[0] < now - self.window:
            dq.popleft()

        if len(dq) >= self.threshold:
            # ban
            cmd = generate_firewall_command(ip, action="block")
            res = self.execute_fn(cmd, execute=self.apply)
            self._banned[ip] = now + self.ban_duration
            # clear events
            self._events[ip].clear()
            return {"ip": ip, "cmd": cmd, "result": res}
        return None

    def run(self, lines: Iterable[str]):
        """Process an iterable of lines (useful for testing or streaming)."""
        for ln in lines:
            res = self.process_line(ln)
            if res:
                yield res
