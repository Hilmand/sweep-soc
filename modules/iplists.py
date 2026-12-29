"""IP blacklist checker for sweep-soc (modernised from Sooty's iplists.py).

Checks IPs against the feeds listed in config/iplists.json. Lists are
downloaded with a timeout and only exact IP matches are reported.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import requests

TIMEOUT = 20


def load_lists(config_path: str | Path = "config/iplists.json") -> list[dict]:
    with open(config_path, encoding="utf-8") as fh:
        return json.load(fh)


def check_ips(ips: list[str], config_path: str | Path = "config/iplists.json") -> dict[str, list[str]]:
    """Return {list_name: [matching IPs]} for every configured feed."""
    # Validate/deduplicate input first; URLs are rejected politely.
    valid: list[str] = []
    for value in ips:
        try:
            valid.append(str(ipaddress.ip_address(value.strip())))
        except ValueError:
            continue
    valid_set = set(valid)

    results: dict[str, list[str]] = {}
    for entry in load_lists(config_path):
        hits: set[str] = set()
        try:
            resp = requests.get(entry["listURL"], timeout=TIMEOUT)
            if resp.status_code == 200:
                listed = set(resp.text.splitlines())
                hits = valid_set & listed
        except requests.RequestException:
            hits = set()
        results[entry["name"]] = sorted(hits)
    return results


def print_results(results: dict[str, list[str]], lists: list[dict]) -> None:
    meta = {entry["name"]: entry for entry in lists}
    print("\nResults:")
    for name, hits in results.items():
        entry = meta.get(name, {})
        if not hits:
            print(f"  {name} - no result")
        else:
            print(
                f"  {entry.get('category', 'list')}: {name} - {len(hits)} hit(s) "
                f"- max age {entry.get('period', '?')}: {entry.get('desc', '')}"
            )
            for ip in hits:
                print(f"      {ip}")
