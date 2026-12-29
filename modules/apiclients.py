"""API clients for sweep-soc: VirusTotal v3, AbuseIPDB, urlscan.io,
HaveIBeenPwned, EmailRep.io, BadIP's and the Tor exit list.

All calls use explicit timeouts and return plain dicts/strings so the CLI
layer only has to format output. Every function degrades gracefully when
its API key is missing.
"""
from __future__ import annotations

import socket
import time
import urllib.parse
from typing import Any

import requests

USER_AGENT = "sweep-soc/2.0.0"
TIMEOUT = 15


def _get(url: str, **kwargs: Any) -> requests.Response:
    kwargs.setdefault("timeout", TIMEOUT)
    kwargs.setdefault("headers", {})
    kwargs["headers"].setdefault("User-Agent", USER_AGENT)
    return requests.get(url, **kwargs)


def _post(url: str, **kwargs: Any) -> requests.Response:
    kwargs.setdefault("timeout", TIMEOUT)
    kwargs.setdefault("headers", {})
    kwargs["headers"].setdefault("User-Agent", USER_AGENT)
    return requests.post(url, **kwargs)


# ---------------------------------------------------------------- VirusTotal
def virustotal_url_report(resource: str, api_key: str) -> dict[str, Any] | None:
    """Look up a URL or IP via VirusTotal API v3.

    Returns {"positives": int, "total": int, "permalink": str} or None when
    the object is unknown / the key is missing. (The v2 API used by Sooty
    1.3.2 was retired by VirusTotal.)"""
    if not api_key or "Enter" in api_key:
        return None
    headers = {"x-apikey": api_key}
    # v3: URLs are addressed by a url_id = base64url(without padding) of the URL
    url_id = _vt_url_id(resource)
    resp = _get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
    if resp.status_code == 404:
        # Fall back to the search-style lookup by submitting for analysis is
        # out of scope for a passive check; report as not found.
        return None
    if resp.status_code != 200:
        return None
    data = resp.json().get("data", {})
    stats = data.get("attributes", {}).get("last_analysis_stats", {})
    positives = sum(v for k, v in stats.items() if k in ("malicious", "suspicious"))
    total = sum(stats.values())
    return {
        "positives": positives,
        "total": total,
        "permalink": f"https://www.virustotal.com/gui/url/{url_id}/detection",
    }


def _vt_url_id(resource: str) -> str:
    import base64

    return base64.urlsafe_b64encode(resource.encode()).decode().rstrip("=")


def virustotal_hash_report(file_hash: str, api_key: str) -> dict[str, Any] | None:
    if not api_key or "Enter" in api_key:
        return None
    resp = _get(
        f"https://www.virustotal.com/api/v3/files/{file_hash}",
        headers={"x-apikey": api_key},
    )
    if resp.status_code != 200:
        return None
    data = resp.json().get("data", {})
    stats = data.get("attributes", {}).get("last_analysis_stats", {})
    positives = sum(v for k, v in stats.items() if k in ("malicious", "suspicious"))
    total = sum(stats.values())
    return {
        "positives": positives,
        "total": total,
        "permalink": f"https://www.virustotal.com/gui/file/{file_hash}/detection",
    }


def virustotal_ip_report(ip: str, api_key: str) -> dict[str, Any] | None:
    if not api_key or "Enter" in api_key:
        return None
    resp = _get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": api_key},
    )
    if resp.status_code != 200:
        return None
    data = resp.json().get("data", {})
    attrs = data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    positives = sum(v for k, v in stats.items() if k in ("malicious", "suspicious"))
    total = sum(stats.values())
    return {
        "positives": positives,
        "total": total,
        "country": attrs.get("country"),
        "asn": attrs.get("asn"),
        "network": attrs.get("network"),
        "permalink": f"https://www.virustotal.com/gui/ip-address/{ip}/detection",
    }


# ------------------------------------------------------------------ AbuseIPDB
def abuseipdb_check(ip: str, api_key: str) -> dict[str, Any] | None:
    if not api_key or "Enter" in api_key:
        return None
    resp = _get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": 180},
        headers={"Key": api_key, "Accept": "application/json"},
    )
    if resp.status_code != 200:
        return None
    return resp.json().get("data")


# ------------------------------------------------------------------- BadIP's
def badips_info(ip: str) -> dict[str, Any] | None:
    try:
        resp = _get(f"https://www.badips.com/get/info/{ip}")
    except requests.RequestException:
        return None
    if resp.status_code != 200:
        return None
    try:
        return resp.json()
    except ValueError:
        return None


# ---------------------------------------------------------------- Tor exits
def tor_exit_check(ip: str) -> bool | None:
    """True/False if the Tor bulk list could be checked, None if unreachable."""
    try:
        resp = _get("https://check.torproject.org/torbulkexitlist")
    except requests.RequestException:
        return None
    if resp.status_code != 200:
        return None
    return ip in set(resp.text.splitlines())


# ----------------------------------------------------------------- urlscan.io
def urlscan_submit(url: str, api_key: str, visibility: str = "public") -> str:
    """Submit a scan; returns the scan UUID. Raises RuntimeError on failure."""
    if not api_key or "Enter" in api_key:
        raise RuntimeError("urlscan.io API key not configured")
    resp = _post(
        "https://urlscan.io/api/v1/scan/",
        headers={"API-Key": api_key, "Content-Type": "application/json"},
        json={"url": url, visibility: True},
    )
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"urlscan submit failed: HTTP {resp.status_code} {resp.text[:200]}")
    return resp.json()["uuid"]


def urlscan_result(uuid: str, api_key: str, wait: int = 45) -> dict[str, Any]:
    time.sleep(wait)
    resp = _get(
        f"https://urlscan.io/api/v1/result/{uuid}/",
        headers={"API-Key": api_key},
    )
    resp.raise_for_status()
    return resp.json()


# --------------------------------------------------------------- HaveIBeenPwned
def hibp_breached_account(email: str, api_key: str) -> list[dict[str, Any]]:
    """Return breach summaries for an account; [] if none/not configured."""
    if not api_key or "Enter" in api_key:
        return []
    resp = _get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}",
        headers={"hibp-api-key": api_key},
    )
    if resp.status_code == 404:
        return []
    if resp.status_code != 200:
        return []
    breaches = []
    for entry in resp.json():
        name = entry.get("Name", "")
        detail = _get(
            f"https://haveibeenpwned.com/api/v3/breach/{name}",
            headers={"hibp-api-key": api_key},
        )
        breaches.append(detail.json() if detail.status_code == 200 else entry)
    return breaches


# ------------------------------------------------------------------ EmailRep
def emailrep_report(email: str, api_key: str) -> dict[str, Any] | None:
    headers = {}
    if api_key and "Enter" not in api_key:
        headers["Key"] = api_key
    resp = _get(f"https://emailrep.io/{urllib.parse.quote(email)}?summary=true", headers=headers)
    if resp.status_code != 200:
        return None
    return resp.json()


# ---------------------------------------------------------------------- misc
def resolve_ip(value: str) -> str:
    """Resolve a hostname to an IP, or return the value itself if it is one."""
    try:
        return socket.gethostbyname(value)
    except (socket.gaierror, UnicodeError):
        return value
