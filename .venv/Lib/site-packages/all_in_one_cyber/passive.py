"""Passive reconnaissance utilities (defensive-only).

This module performs non-destructive, passive information-gathering:
- DNS resolution using the system resolver
- HTTP header retrieval via `httpx.head`

Do NOT use against systems you do not have permission to test.
"""
from typing import Any, Dict, List
import socket
from urllib.parse import urlparse
import httpx
import ssl
import hashlib
from datetime import datetime, timezone
from typing import Optional


def resolve_host(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({item[4][0] for item in infos})
        return ips
    except Exception:
        return []


def fetch_headers(url: str) -> Dict[str, Any]:
    try:
        resp = httpx.head(url, timeout=5.0, follow_redirects=True)
        return {"status_code": resp.status_code, "headers": dict(resp.headers)}
    except Exception as e:
        return {"error": str(e)}


def gather_passive(target: str) -> Dict[str, Any]:
    host = target
    if target.startswith("http://") or target.startswith("https://"):
        url = target
        host = urlparse(target).hostname or target
    else:
        url = f"https://{target}"

    return {
        "target": target,
        "resolved_ips": resolve_host(host),
        "http": fetch_headers(url),
        "ssl": fetch_certificate(host),
    }


def fetch_certificate(host: str, port: int = 443) -> Dict[str, Any]:
    """Retrieve SSL certificate details from host:port (non-destructive).

    Returns the peer certificate as returned by `SSLSocket.getpeercert()` or
    an error dict on failure.
    """
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                # get binary form for fingerprint
                try:
                    der = ssock.getpeercert(binary_form=True)
                    fp = hashlib.sha256(der).hexdigest()
                except Exception:
                    fp = None
                parsed = parse_certificate(cert)
                if fp:
                    parsed["fingerprint_sha256"] = fp
                return parsed
    except Exception as e:
        return {"error": str(e)}


def _parse_time(timestr: str) -> Optional[datetime]:
    # expected format: 'Jun 10 12:00:00 2030 GMT'
    try:
        return datetime.strptime(timestr, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except Exception:
        return None


def parse_certificate(cert: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize the certificate dict returned by SSLSocket.getpeercert().

    Returns a structured dict with: `subject_cn`, `issuer_cn`, `not_before`,
    `not_after`, `subject_alt_names`, and `days_until_expiry` when available.
    """
    if not cert:
        return {"error": "no-certificate"}

    def _find_cn(name_tuple):
        # name_tuple commonly: ((('commonName', 'example.com'),),)
        try:
            for part in name_tuple:
                for kv in part:
                    if kv[0].lower() == "commonname" or kv[0].lower() == "commonName" or kv[0].lower() == "cn":
                        return kv[1]
        except Exception:
            return None
        return None

    subject_cn = None
    issuer_cn = None
    san_list: List[str] = []
    not_before = None
    not_after = None

    if "subject" in cert:
        subject_cn = _find_cn(cert.get("subject"))

    if "issuer" in cert:
        issuer_cn = _find_cn(cert.get("issuer"))

    if "subjectAltName" in cert:
        try:
            san_list = [v for (k, v) in cert.get("subjectAltName") if k.upper() == "DNS"]
        except Exception:
            san_list = []

    if "notBefore" in cert:
        not_before = _parse_time(cert.get("notBefore"))
    if "notAfter" in cert:
        not_after = _parse_time(cert.get("notAfter"))

    days_until = None
    if not_after:
        delta = not_after - datetime.now(timezone.utc)
        days_until = delta.days

    return {
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "subject_alt_names": san_list,
        "days_until_expiry": days_until,
    }
