from typing import List, Dict
from datetime import datetime

from .passive import gather_passive


def ssh_hardening_snippet() -> Dict:
    """Return recommended sshd_config lines and an explanation."""
    snippet = [
        "PermitRootLogin no",
        "PasswordAuthentication no",
        "ChallengeResponseAuthentication no",
        "UsePAM yes",
        "AllowUsers your_user_here",
        "PubkeyAuthentication yes",
    ]
    explanation = (
        "Disable password-based auth, disable root login, require keys, and limit allowed users. "
        "Replace `your_user_here` with actual usernames and ensure key deployment prior to disabling passwords."
    )
    return {"snippet": snippet, "explanation": explanation}


def nginx_rate_limit_snippet() -> str:
    return (
        "limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;\n"
        "server {\n    location /login {\n        limit_req zone=one burst=5 nodelay;\n    }\n}"
    )


def apache_rate_limit_snippet() -> str:
    return (
        "# Example using mod_evasive/mod_security – configure per your distro.\n"
        "# See mod_evasive documentation for recommended settings."
    )


def tls_renewal_advice(domain: str) -> Dict:
    """Check certificate expiry via `gather_passive` and return advice if nearing expiry."""
    res = gather_passive(domain)
    ssl = res.get("ssl") or {}
    days = ssl.get("days_until_expiry")
    advice = {}
    if isinstance(days, int):
        if days <= 7:
            advice["level"] = "urgent"
            advice["message"] = f"Certificate expires in {days} days — renew immediately (ACME/CA)."
        elif days <= 30:
            advice["level"] = "warning"
            advice["message"] = f"Certificate expires in {days} days — plan renewal."
        else:
            advice["level"] = "ok"
            advice["message"] = f"Certificate valid for {days} days."
    else:
        advice["level"] = "unknown"
        advice["message"] = "No certificate info available."
    advice["checked_at"] = datetime.utcnow().isoformat() + "Z"
    advice["cert"] = ssl
    return advice
