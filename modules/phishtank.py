"""PhishTank checker for sweep-soc (modernised from Sooty's phishtank.py).

Supports the online API and an optional local database download
(data/phishtank.json, refreshed when older than 6 hours).
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse

import requests

try:
    import wget  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - wget is optional
    wget = None  # type: ignore[assignment]

DB_FILE = os.path.join("data", "phishtank.json")
DB_MAX_AGE_SECONDS = 6 * 60 * 60
TIMEOUT = 20


def _db_valid() -> bool:
    if not os.path.isfile(DB_FILE):
        return False
    return (time.time() - os.path.getmtime(DB_FILE)) <= DB_MAX_AGE_SECONDS


def _download_db() -> bool:
    os.makedirs(os.path.dirname(DB_FILE), exist_ok=True)
    try:
        if wget is not None:
            wget.download("https://data.phishtank.com/data/online-valid.json", DB_FILE)
        else:
            resp = requests.get(
                "https://data.phishtank.com/data/online-valid.json", timeout=60
            )
            resp.raise_for_status()
            with open(DB_FILE, "wb") as fh:
                fh.write(resp.content)
        return True
    except Exception as exc:
        print(f"  PhishTank DB download failed ({exc}); using online API instead.")
        return False


def check_local(url: str) -> dict | None:
    hostname = urllib.parse.urlparse(url).hostname or ""
    with open(DB_FILE, encoding="utf-8") as fh:
        db = json.load(fh)
    related = []
    for entry in db:
        if entry.get("url") == url:
            return {
                "url": entry["url"],
                "in_database": True,
                "phish_id": entry.get("phish_id"),
                "phish_detail_page": entry.get("phish_detail_url"),
                "verified": entry.get("verified"),
                "verified_at": entry.get("verification_time"),
                "valid": entry.get("online"),
                "target": entry.get("target"),
                "related": related,
            }
        if hostname and hostname in entry.get("url", ""):
            related.append(entry.get("url"))
    return {"url": url, "in_database": False, "related": related}


def check_online(url: str, appname: str, api_key: str) -> dict | None:
    try:
        resp = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data={"url": url, "format": "json", "app_key": api_key},
            headers={"User-Agent": appname or "sweep-soc"},
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        print(f"  PhishTank request failed: {exc}")
        return None
    if resp.status_code != 200:
        print(f"  Error reaching PhishTank. Status code {resp.status_code}")
        return None
    return resp.json().get("results")


def check_url(url: str, use_local_db: bool, appname: str, api_key: str) -> dict | None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        print("  Not a valid http/https URL. Please enter the full URL.")
        return None
    if use_local_db:
        print("  Checking the local PhishTank database...")
        if _db_valid() or _download_db():
            return check_local(url)
        print("  Local database unavailable; falling back to online API.")
    else:
        print("  Checking PhishTank online...")
    return check_online(url, appname, api_key)


def print_report(result: dict | None) -> None:
    if not result:
        print("  No results found")
        return
    print("\nPhishTank Report:")
    print(f"   URL:        {result.get('url')}")
    print(f"   In Database:{result.get('in_database')}")
    if result.get("in_database"):
        print(f"   Phish ID:   {result.get('phish_id')}")
        print(f"   Detail Page:{result.get('phish_detail_page')}")
        print(f"   Verified:   {result.get('verified')} at {result.get('verified_at')}")
        print(f"   Online:     {result.get('valid')}")
        if result.get("target"):
            print(f"   Target:     {result.get('target')}")
    related = result.get("related") or []
    if related:
        print("   Related URLs on this domain:")
        for item in related[:10]:
            print(f"     - {item}")
