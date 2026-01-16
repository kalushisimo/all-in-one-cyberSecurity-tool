import json
import platform
import subprocess
from typing import List, Dict, Optional

from rich.console import Console

console = Console()


def send_webhook_alert(url: str, payload: Dict) -> bool:
    """Send a JSON POST to a webhook URL. Returns True on 2xx, False otherwise.

    This helper uses the stdlib to avoid adding new dependencies.
    """
    try:
        import urllib.request

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.getcode()
            return 200 <= status < 300
    except Exception as e:
        console.print(f"[red]Webhook send failed:[/red] {e}")
        return False


def generate_firewall_command(ip: str, action: str = "block", platform_hint: Optional[str] = None) -> str:
    """Return a platform-specific command string to block or unblock an IP.

    This function does not execute anything; it only returns the recommended command
    for an administrator to run.
    """
    p = platform_hint or platform.system().lower()
    if isinstance(p, str):
        p = p.lower()

    if action not in ("block", "unblock"):
        raise ValueError("action must be 'block' or 'unblock'")

    if 'windows' in p:
        # netsh advfirewall rule add name="Block IP <ip>" dir=in action=block remoteip=<ip>
        if action == "block":
            return f'netsh advfirewall firewall add rule name="Block IP {ip}" dir=in action=block remoteip={ip}'
        else:
            return f'netsh advfirewall firewall delete rule name="Block IP {ip}"'

    # fallback: iptables (Linux)
    if 'linux' in p:
        if action == "block":
            return f'sudo iptables -A INPUT -s {ip} -j DROP'
        else:
            return f'sudo iptables -D INPUT -s {ip} -j DROP'

    # generic: advise using host-based firewall
    if action == "block":
        return f"# BLOCK {ip} — please run a platform-appropriate firewall command as admin"
    return f"# UNBLOCK {ip} — please run a platform-appropriate firewall command as admin"


def apply_firewall_command(cmd: str) -> Dict:
    """Stub to apply a firewall command.

    For safety this currently does NOT execute the command. It returns a dict describing
    what would be done. If you want live apply, replace this helper with one that calls
    subprocess with care and proper privileges.
    """
    return {"applied": False, "command": cmd, "note": "dry-run: not executed"}


def execute_firewall_command(cmd: str, execute: bool = False) -> Dict:
    """Execute a firewall command when `execute` is True.

    - If `execute` is False, this behaves like a dry-run and returns what would be executed.
    - If `execute` is True, this calls subprocess.run and returns output and exit status.

    IMPORTANT: callers must ensure the user explicitly permitted execution (interactive
    confirmation or an environment guard like `ALLINONE_ALLOW_FIREWALL_CHANGES=1`).
    """
    if not execute:
        return {"applied": False, "command": cmd, "note": "dry-run: not executed"}

    try:
        # Use shell=True because commands are generated as strings with platform tooling.
        completed = subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)
        return {
            "applied": True,
            "command": cmd,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except Exception as e:
        return {"applied": False, "command": cmd, "error": str(e)}


def generate_rollback_command(ip: str, platform_hint: Optional[str] = None) -> str:
    """Generate a rollback/unblock command for an IP (inverse of block)."""
    return generate_firewall_command(ip, action="unblock", platform_hint=platform_hint)


def send_to_soar(api_url: str, api_token: str, payload: Dict) -> Dict:
    """Send a remediation event to a SOAR/EDR endpoint using a bearer token.

    Returns a dict with status and response body (best-effort). Do not store tokens on disk.
    """
    try:
        import urllib.request

        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"
        req = urllib.request.Request(api_url, data=data, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8")
            return {"ok": True, "status": resp.getcode(), "body": body}
    except Exception as e:
        console.print(f"[red]SOAR send failed:[/red] {e}")
        return {"ok": False, "error": str(e)}


def detect_listening_ports() -> List[Dict]:
    """Detect listening ports on the local host using `netstat -an` parsing.

    Returns a list of dicts: {"proto": "tcp", "address": "0.0.0.0", "port": 22}
    This is a best-effort cross-platform helper and may be fuzzy on some systems.
    """
    try:
        completed = subprocess.run("netstat -an", shell=True, capture_output=True, text=True, check=False)
        out = completed.stdout or completed.stderr or ""
    except Exception:
        return []

    lines = out.splitlines()
    results: List[Dict] = []
    for ln in lines:
        l = ln.strip()
        # Look for LISTEN or LISTENING entries
        if not ("LISTEN" in l or "LISTENING" in l):
            continue
        parts = l.split()
        # Different systems have different column layouts; search for local address
        addr_part = None
        for p in parts:
            if ":" in p or p.count('.') >= 1:
                addr_part = p
                break
        if not addr_part:
            continue
        # split address:port
        if addr_part.count(":") >= 2 and '[' in addr_part:
            # IPv6 like [::]:80
            addr = addr_part
            port = addr_part.split("]:")[-1]
        else:
            if addr_part.rfind(":") != -1:
                addr, port = addr_part.rsplit(":", 1)
            elif addr_part.rfind('.') != -1 and addr_part.count('.') >= 1:
                # Sometimes netstat shows ip.port style
                addr_port = addr_part.replace('.', ':')
                if ':' in addr_port:
                    addr, port = addr_port.rsplit(":", 1)
                else:
                    continue
            else:
                continue
        try:
            port_num = int(port)
        except Exception:
            continue
        proto = "tcp" if "TCP" in l.upper() else "udp"
        results.append({"proto": proto, "address": addr, "port": port_num})
    return results


def generate_port_restriction_command(port: int, action: str = "block", platform_hint: Optional[str] = None) -> str:
    """Generate a firewall command to block/unblock external access to a local port.

    By default this will block the port for incoming connections.
    """
    if action not in ("block", "unblock"):
        raise ValueError("action must be 'block' or 'unblock'")
    p = platform_hint or platform.system().lower()
    if isinstance(p, str):
        p = p.lower()
    if 'windows' in p:
        if action == "block":
            return f'netsh advfirewall firewall add rule name="Block Port {port}" dir=in action=block localport={port} protocol=TCP'
        else:
            return f'netsh advfirewall firewall delete rule name="Block Port {port}"'
    if 'linux' in p:
        if action == "block":
            return f'sudo iptables -A INPUT -p tcp --dport {port} -j DROP'
        else:
            return f'sudo iptables -D INPUT -p tcp --dport {port} -j DROP'
    return f"# Restrict port {port} — run a platform-appropriate firewall command as admin"

