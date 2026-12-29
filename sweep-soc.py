#!/usr/bin/env python3
"""
    Title:      sweep-soc
    Desc:       The SOC Analyst's all-in-one CLI tool to automate and speed up workflow.
    Author:     Hilmand
    Version:    2.0.0
    GitHub URL: https://github.com/Hilmand/sweep-soc

    Modernised successor to Sooty 1.3.2 (Connor Jackson / TheresAFewConors):
    VirusTotal API v3, cross-platform .eml parsing (no Outlook required),
    updated dependencies, loop-based menus, and graceful API-key handling.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import socket
import sys
from datetime import datetime
from pathlib import Path

try:
    import strictyaml
except ImportError:  # pragma: no cover
    strictyaml = None  # type: ignore[assignment]

from modules import apiclients, decoders, emailanalysis, iplists, phishtank
from modules.titleopen import show_banner

VERSION = "2.0.0"
REPO_URL = "https://github.com/Hilmand/sweep-soc"
WIKI_URL = "https://github.com/Hilmand/sweep-soc/wiki"

# --------------------------------------------------------------------- config
CONFIG: dict = {}


def load_config(path: str = "config.yaml") -> dict:
    """Load config.yaml if present; otherwise run with empty defaults."""
    global CONFIG
    config_path = Path(path)
    if not config_path.exists():
        print(
            "[!] config.yaml not found - running without API keys.\n"
            "    Copy example_config.yaml to config.yaml and add your keys."
        )
        CONFIG = {}
        return CONFIG
    text = config_path.read_text(encoding="utf-8")
    if strictyaml is not None:
        CONFIG = dict(strictyaml.load(text).data or {})
    else:  # minimal fallback parser for the flat example layout
        CONFIG = {}
        for line in text.splitlines():
            m = re.match(r"^([A-Z_]+):\s*'?([^']*)'?\s*$", line)
            if m:
                CONFIG[m.group(1)] = m.group(2)
    return CONFIG


def _key(name: str) -> str:
    value = CONFIG.get(name, "")
    return value if isinstance(value, str) else ""


def _has_key(name: str) -> bool:
    value = _key(name)
    return bool(value) and "Enter" not in value


def output_dir() -> Path:
    today = datetime.now().strftime("%m-%d-%Y")
    folder = Path("output") / today
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def write_report(filename: str, lines: list[str]) -> Path:
    path = output_dir() / filename
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def prompt(message: str) -> str:
    try:
        return input(message).strip()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting sweep-soc... done")
        raise SystemExit(0) from None


def ask_file(message: str = "Enter file path: ") -> str:
    """Ask for a file path (headless-safe; replaces tkinter dialogs)."""
    return prompt(message)


def hash_file(path: str) -> str:
    hasher = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


# ----------------------------------------------------------------------- menus
def main_menu() -> None:
    print("\n --------------------------------- ")
    print("\n           S W E E P - S O C         ")
    print("\n --------------------------------- ")
    print(" What would you like to do? ")
    print(" OPTION 1: Sanitise URL for emails")
    print(" OPTION 2: Decoders (PP, URL, SafeLinks, Unfurl...)")
    print(" OPTION 3: Reputation Checker")
    print(" OPTION 4: DNS Tools")
    print(" OPTION 5: Hashing Functions")
    print(" OPTION 6: Phishing Analysis")
    print(" OPTION 7: URLScan.io")
    print(" OPTION 9: Extras")
    print(" OPTION 0: Exit Tool")


def decoder_menu() -> None:
    print("\n --------------------------------- ")
    print("           D E C O D E R S        ")
    print(" --------------------------------- ")
    print(" OPTION 1: ProofPoint Decoder")
    print(" OPTION 2: URL Decoder")
    print(" OPTION 3: Office SafeLinks Decoder")
    print(" OPTION 4: URL Unshortener")
    print(" OPTION 5: Base64 Decoder")
    print(" OPTION 6: Cisco Password 7 Decoder")
    print(" OPTION 7: Unfurl URL")
    print(" OPTION 0: Back to Main Menu")


def dns_menu() -> None:
    print("\n --------------------------------- ")
    print("         D N S    T O O L S        ")
    print(" --------------------------------- ")
    print(" OPTION 1: Reverse DNS Lookup")
    print(" OPTION 2: DNS Lookup")
    print(" OPTION 3: WHOIS Lookup")
    print(" OPTION 0: Back to Main Menu")


def hash_menu() -> None:
    print("\n --------------------------------- ")
    print(" H A S H I N G   F U N C T I O N S ")
    print(" --------------------------------- ")
    print(" OPTION 1: Hash a file")
    print(" OPTION 2: Hash text input")
    print(" OPTION 3: Check a hash (VirusTotal)")
    print(" OPTION 4: Hash a file and check it (VirusTotal)")
    print(" OPTION 0: Back to Main Menu")


def phishing_menu() -> None:
    print("\n --------------------------------- ")
    print("          P H I S H I N G          ")
    print(" --------------------------------- ")
    print(" OPTION 1: Analyze an Email (.eml / .msg)")
    print(" OPTION 2: Analyze an Email Address (EmailRep.io)")
    print(" OPTION 3: Generate an Email Template based on Analysis")
    print(" OPTION 4: Analyze a URL with PhishTank")
    print(" OPTION 9: HaveIBeenPwned Lookup")
    print(" OPTION 0: Back to Main Menu")


def extras_menu() -> None:
    print("\n --------------------------------- ")
    print("            E X T R A S            ")
    print(" --------------------------------- ")
    print(" OPTION 1: About sweep-soc")
    print(" OPTION 2: Credits")
    print(" OPTION 3: Version")
    print(" OPTION 4: Wiki")
    print(" OPTION 5: GitHub Repo")
    print(" OPTION 0: Back to Main Menu")


# --------------------------------------------------------------------- actions
def url_sanitise() -> None:
    url = prompt("Enter URL to sanitize: ")
    print("\n" + decoders.sanitise_url(url))


def proofpoint_decoder() -> None:
    rewritten = prompt(" Enter ProofPoint Link: ")
    decoded = decoders.decode_proofpoint(rewritten)
    if decoded:
        print(f"\n Decoded Link: {decoded}")
    else:
        print(" No valid Proofpoint URL found in input.")


def url_decoder() -> None:
    print(decoders.decode_url(prompt(" Enter URL: ")))


def safelinks_decoder() -> None:
    print(decoders.decode_safelinks(prompt(" Enter URL: ")))


def unshorten_url() -> None:
    import requests

    link = prompt(" Enter URL: ")
    try:
        resp = requests.get(f"https://unshorten.me/s/{link}", timeout=15)
        print(resp.text)
    except requests.RequestException as exc:
        print(f" Unshorten failed: {exc}")


def b64_decoder() -> None:
    value = prompt(" Enter Base64 string: ")
    try:
        print(" Decoded String: " + decoders.decode_base64(value))
    except Exception:
        print(" No Base64 Encoded String Found")


def cisco7_decoder() -> None:
    try:
        print("Password: " + decoders.decode_cisco7(prompt(" Enter Cisco Password 7: ")))
    except Exception as exc:
        print(f" Error: {exc}")


def unfurl_url() -> None:
    try:
        print(decoders.unfurl_url(prompt("Enter URL to Unfurl: ")))
    except ImportError:
        print(" dfir-unfurl is not installed (pip install dfir-unfurl).")


def whois_print(ip: str, lines: list[str] | None = None) -> None:
    """Print a WhoIs report; falls back to resolving domains to IPs first."""
    try:
        from ipwhois import IPWhois
    except ImportError:
        print(" ipwhois is not installed (pip install ipwhois).")
        return
    target = ip
    try:
        result = IPWhois(target).lookup_whois()
    except Exception:
        try:
            resolved = socket.gethostbyname(re.sub(r"https?://", "", ip))
        except (socket.gaierror, UnicodeError):
            print("\n  IP or Domain not Found")
            return
        print(f"  Resolved Address: {resolved}")
        try:
            result = IPWhois(resolved).lookup_whois()
        except Exception:
            print("\n  IP or Domain not Found")
            return
    net = (result.get("nets") or [{}])[0]
    addr = str(net.get("address", "")).replace("\n", ", ")
    report = [
        "",
        " WHO IS REPORT:",
        f"  CIDR:      {net.get('cidr')}",
        f"  Name:      {net.get('name')}",
        f"  Range:     {net.get('range')}",
        f"  Descr:     {net.get('description')}",
        f"  Country:   {net.get('country')}",
        f"  State:     {net.get('state')}",
        f"  City:      {net.get('city')}",
        f"  Address:   {addr}",
        f"  Post Code: {net.get('postal_code')}",
        f"  Created:   {net.get('created')}",
        f"  Updated:   {net.get('updated')}",
    ]
    for line in report:
        print(line)
    if lines is not None:
        lines.extend(report)


def rep_checker() -> None:
    raw = prompt("Enter IP, URL or Email Address: ").split()
    if not raw:
        return
    target = raw[0]

    email_match = re.findall(r"\S+@\S+", target)
    if email_match:
        print(" Email Detected...")
        analyze_email(email_match[0])
        return

    lines: list[str] = []
    whois_print(target, lines)
    resolved_ip = apiclients.resolve_ip(re.sub(r"https?://", "", target))
    lines.append(f"\n Resolved IP: {resolved_ip}")

    vt = apiclients.virustotal_ip_report(resolved_ip, _key("VT_API_KEY"))
    lines.append("\n VirusTotal Report:")
    if vt:
        lines.append(f"   Detections: {vt['positives']}/{vt['total']}")
        lines.append(f"   Country:    {vt.get('country')}  ASN: {vt.get('asn')}")
        lines.append(f"   Network:    {vt.get('network')}")
        lines.append(f"   Report:     {vt['permalink']}")
    else:
        lines.append("   No VirusTotal data (check API key)")

    tor = apiclients.tor_exit_check(resolved_ip)
    lines.append("\n TOR Exit Node Report:")
    lines.append("   TOR LIST UNREACHABLE" if tor is None else
                 f"   {resolved_ip} IS a TOR Exit Node" if tor else
                 f"   {resolved_ip} is NOT a TOR Exit Node")

    badips = apiclients.badips_info(resolved_ip)
    lines.append("\n BadIP's Report:")
    if badips and badips.get("suc"):
        count = (badips.get("ReporterCount") or {}).get("sum", "?")
        lines.append(f"   Total Reports: {count}")
        for category, ts in (badips.get("LastReport") or {}).items():
            when = datetime.fromtimestamp(ts).isoformat()
            lines.append(f"   - {category}: {when}")
    else:
        lines.append("   IP not found on BadIP's")

    abuse = apiclients.abuseipdb_check(resolved_ip, _key("AB_API_KEY"))
    lines.append("\n ABUSEIPDB Report:")
    if abuse:
        lines.append(f"   IP:          {abuse.get('ipAddress')}")
        lines.append(f"   Reports:     {abuse.get('totalReports')}")
        lines.append(f"   Abuse Score: {abuse.get('abuseConfidenceScore')}%")
        lines.append(f"   Last Report: {abuse.get('lastReportedAt')}")
    else:
        lines.append("   No AbuseIPDB data (check API key)")

    lines.append("\n Checking against IP blacklists:")
    try:
        results = iplists.check_ips([resolved_ip])
        buf: list[str] = []
        for name, hits in results.items():
            if hits:
                buf.append(f"   {name}: {hits}")
        lines.extend(buf or ["   No blacklist hits"])
    except Exception as exc:
        lines.append(f"   Blacklist check failed: {exc}")

    for line in lines:
        print(line)
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", target)
    path = write_report(f"{safe_name}.txt", lines)
    print(f"\n Report saved to {path}")


def reverse_dns_lookup() -> None:
    target = prompt(" Enter IP to check: ")
    try:
        print("\n " + socket.gethostbyaddr(target)[0])
    except (socket.herror, UnicodeError):
        print(" Hostname not found")


def dns_lookup() -> None:
    target = re.sub(r"https?://", "", prompt(" Enter Domain Name to check: "))
    try:
        print("\n " + socket.gethostbyname(target))
    except (socket.gaierror, UnicodeError):
        print("Website not found")


def whois_lookup() -> None:
    whois_print(prompt(" Enter IP / Domain: "))


def hash_file_action() -> None:
    path = ask_file(" Enter file path to hash: ")
    try:
        print(" MD5 Hash: " + hash_file(path))
    except OSError as exc:
        print(f" Error: {exc}")


def hash_text_action() -> None:
    text = prompt(" Enter the text to be hashed: ")
    print(" MD5 Hash: " + hashlib.md5(text.encode("utf-8")).hexdigest())


def _vt_hash_action(file_hash: str) -> None:
    result = apiclients.virustotal_hash_report(file_hash, _key("VT_API_KEY"))
    if result is None:
        print("\n Hash was not found in Malware Database (or no API key configured)")
    else:
        print(f" VirusTotal Report: {result['positives']}/{result['total']} detections found")
        print(f"   Report Link: {result['permalink']}")


def hash_rating() -> None:
    _vt_hash_action(prompt(" Enter Hash of file: "))


def hash_and_check() -> None:
    path = ask_file(" Enter file path to hash and check: ")
    try:
        digest = hash_file(path)
    except OSError as exc:
        print(f" Error: {exc}")
        return
    print(" MD5 Hash: " + digest)
    _vt_hash_action(digest)


def analyze_phish() -> None:
    path = ask_file(" Enter path to email file (.eml / .msg): ")
    try:
        parsed = emailanalysis.parse_email_file(path)
    except Exception as exc:
        print(f" Error Opening File: {exc}")
        return
    print("\n Extracting Headers...")
    print(f"   FROM:      {parsed.sender_name} <{parsed.sender_email}>")
    print(f"   TO:        {parsed.to}")
    print(f"   SUBJECT:   {parsed.subject}")
    print(f"   CC:        {parsed.cc}")
    print(f"   Sent On:   {parsed.sent_on}")
    print("\n Extracting Links...")
    if parsed.links:
        for link in parsed.links:
            print(f"   {link}")
    else:
        print(" No Links Found...")
    print("\n Extracting Email Addresses...")
    if parsed.emails:
        for addr in parsed.emails:
            print(f"   {addr}")
    else:
        print(" No Emails Found...")
    print("\n Extracting IP Addresses...")
    if parsed.ips:
        for ip in parsed.ips:
            print(f"   {ip}")
    else:
        print(" No IP Addresses Found...")
    if parsed.sender_email:
        analyze_email(parsed.sender_email)


def hibp_lookup() -> None:
    account = prompt(" Enter email: ")
    breaches = apiclients.hibp_breached_account(account, _key("HIBP_API_KEY"))
    if not breaches:
        print(" No Entries found in Database (or no HIBP API key configured)")
        return
    print("\n The account has been found in the following breaches:")
    for breach in breaches:
        print(f"\n   Title:      {breach.get('Title')}")
        print(f"   Domain:     {breach.get('Domain')}")
        print(f"   Breach Date:{breach.get('BreachDate')}")
        print(f"   Pwn Count:  {breach.get('PwnCount')}")
        print(f"   Data leaked:{breach.get('DataClasses')}")


def analyze_email_input() -> None:
    analyze_email(prompt(" Enter Email Address to Analyze: "))


def analyze_email(email: str) -> None:
    report = apiclients.emailrep_report(email, _key("EMAILREP_API_KEY"))
    if report is None:
        print(" Error Analyzing Submitted Email (check EmailRep API key)")
        return
    details = report.get("details", {})
    lines = [
        "",
        " Email Analysis Report ",
        f"   Email:       {report.get('email')}",
        f"   Reputation:  {report.get('reputation')}",
        f"   Suspicious:  {report.get('suspicious')}",
        f"   Spotted:     {report.get('references')} Times",
        f"   Blacklisted: {details.get('blacklisted')}",
        f"   Last Seen:   {details.get('last_seen')}",
        f"   Known Spam:  {details.get('spam')}",
        "",
        " Domain Report ",
        f"   Domain:        @{email.split('@')[-1]}",
        f"   Domain Exists: {details.get('domain_exists')}",
        f"   Domain Rep:    {details.get('domain_reputation')}",
        f"   Domain Age:    {details.get('days_since_domain_creation')} Days",
        f"   New Domain:    {details.get('new_domain')}",
        f"   Deliverable:   {details.get('deliverable')}",
        f"   Free Provider: {details.get('free_provider')}",
        f"   Disposable:    {details.get('disposable')}",
        f"   Spoofable:     {details.get('spoofable')}",
        "",
        " Malicious Activity Report ",
        f"   Malicious Activity: {details.get('malicious_activity')}",
        f"   Recent Activity:    {details.get('malicious_activity_recent')}",
        f"   Credentials Leaked: {details.get('credentials_leaked')}",
        f"   Found in breach:    {details.get('data_breach')}",
        "",
        " Profiles Found ",
    ]
    profiles = details.get("profiles") or []
    lines.extend([f"   - {p}" for p in profiles] or ["   No Profiles Found For This User"])
    lines.append("\n Summary of Report: ")
    for sentence in re.split(r"\.\s*", report.get("summary") or ""):
        if sentence:
            lines.append(f"   {sentence}")
    for line in lines:
        print(line)
    if details.get("data_breach") and _has_key("HIBP_API_KEY"):
        print("\n Breach details (HaveIBeenPwned):")
        hibp_lookup_for(email)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", email)
    write_report(f"{safe}.txt", lines)


def hibp_lookup_for(email: str) -> None:
    for breach in apiclients.hibp_breached_account(email, _key("HIBP_API_KEY")):
        print(f"   Title: {breach.get('Title')}  Date: {breach.get('BreachDate')}  Data: {breach.get('DataClasses')}")


def email_template_gen() -> None:
    path = ask_file(" Enter path to email file (.eml / .msg): ")
    try:
        parsed = emailanalysis.parse_email_file(path)
    except Exception as exc:
        print(f" Error importing email for template generator: {exc}")
        return

    sender = parsed.sender_email
    report = apiclients.emailrep_report(sender, _key("EMAILREP_API_KEY")) if sender else None
    details = (report or {}).get("details", {})

    verdicts: dict[str, int] = {}
    if _has_key("VT_API_KEY"):
        for link in parsed.links:
            vt = apiclients.virustotal_url_report(link, _key("VT_API_KEY"))
            verdicts[decoders.sanitise_url(link)] = vt["positives"] if vt else 0
    malicious_links = [k for k, v in verdicts.items() if v >= 1]

    if details.get("spam") or (report or {}).get("suspicious") or details.get("blacklisted") or details.get("malicious_activity"):
        classification = "potentially suspicious"
    else:
        classification = "potentially benign"
    if malicious_links:
        classification = "potentially malicious"

    recipient = (parsed.to or "team").split(",")[0].strip()
    out = [
        "",
        f"Hi {recipient},",
        "",
        "Thanks for your recent submission.",
        "",
        f"I have completed my analysis of the submitted mail and have classed it as {classification}.",
    ]
    if report:
        out.append(f"The sender has a reputation score of {report.get('reputation')}, for the following reasons:")
        if details.get("spam"):
            out.append(" - The sender has been reported for sending spam in the past.")
        if report.get("suspicious"):
            out.append(" - It has been marked as suspicious on reputation checking websites.")
        if details.get("free_provider"):
            out.append(" - The sender is using a free provider.")
        if isinstance(details.get("days_since_domain_creation"), (int, float)) and details["days_since_domain_creation"] < 365:
            out.append(" - The domain is less than a year old.")
        if details.get("blacklisted"):
            out.append(" - It has been blacklisted on several sites.")
        if details.get("data_breach"):
            out.append(" - Has been seen in data breaches")
        if details.get("credentials_leaked"):
            out.append(" - The credentials have been leaked for this address")
        if details.get("malicious_activity"):
            out.append(" - This sender has been flagged for malicious activity.")
    if malicious_links:
        out.append("\nThe following potentially malicious links were found embedded in the body of the mail:")
        out.extend(f" - {link}" for link in malicious_links)
    out.append("\nAs such, I would recommend the following:")
    if classification == "potentially malicious":
        out.append(" - If you clicked any links or entered information into any displayed webpages let us know asap.")
        out.append(" - I will be reaching out to have this sender blocked to prevent the sending of further mails as part of our remediation effort.")
    elif classification == "potentially suspicious":
        out.append(" - Delete and Ignore the mail for the time being.")
        out.append(" - I will be reaching out to have this sender blocked to prevent the sending of further mails as part of our remediation effort.")
    else:
        out.append(" - If you were not expecting this mail, please delete and ignore.")
        out.append(" - If you receive further mails from this sender, you can use your mail vendor's spam function to block further mails.")
    out.append("\nWe appreciate your diligence in reporting this mail.\n\nRegards,")
    for line in out:
        print(line)
    write_report("phishing_response_template.txt", out)


def phishtank_module() -> None:
    cfg = CONFIG.get("phishtank") if isinstance(CONFIG.get("phishtank"), dict) else {}
    if not cfg and "phishtank" not in CONFIG:
        print("Missing configuration for phishtank in the config.yaml file.")
        return
    url = prompt(" Enter the URL to be checked: ")
    download = cfg.get("download", False)
    use_local = download is True or str(download).lower() == "true"
    result = phishtank.check_url(url, use_local, str(cfg.get("appname", "sweep-soc")), _key("PHISHTANK_API_KEY") or str(cfg.get("api", "")))
    phishtank.print_report(result)


def urlscan_action() -> None:
    url = prompt("\nEnter url: ")
    choice = prompt('\nSet scan visibility to Public? \nType "1" for Public or "2" for Private: ')
    visibility = "public" if choice == "1" else "private"
    try:
        uuid = apiclients.urlscan_submit(url, _key("URLSCAN_IO_KEY"), visibility)
    except Exception as exc:
        print(f" Error reaching URLScan.io: {exc}")
        return
    print(f"\nNow scanning {url}. Check back in around 1 minute (UUID: {uuid}).")
    try:
        result = apiclients.urlscan_result(uuid, _key("URLSCAN_IO_KEY"))
    except Exception as exc:
        print(f" Error retrieving scan result: {exc}")
        return
    task = result.get("task", {})
    verdicts = result.get("verdicts", {})
    overall = verdicts.get("overall", {})
    urlscan = verdicts.get("urlscan", {})
    print("\nurlscan.io Report:")
    print(f"URL: {task.get('url')}")
    print(f"Overall Verdict Score: {overall.get('score')}  Malicious: {overall.get('malicious')}")
    print(f"urlscan Score: {urlscan.get('score')}  Malicious: {urlscan.get('malicious')}")
    for category in urlscan.get("categories") or []:
        print(f"\t{category}")
    for engine in (verdicts.get("engines", {}) or {}).get("verdicts") or []:
        print(f"{engine.get('engine')} score: {engine.get('score')}")
        for item in engine.get("categories") or []:
            print(f"\t{item}")
    print(f"\nSee full report for more details: {task.get('reportURL')}")


def extras(choice: str) -> None:
    if choice == "1":
        print(" sweep-soc is a tool developed and targeted to help automate some tasks that SOC Analysts perform.")
        print(" Modernised successor to Sooty 1.3.2 by Connor Jackson (TheresAFewConors).")
    elif choice == "2":
        print(" CREDITS")
        print(" Original Sooty by Connor Jackson (TheresAFewConors) and contributors:")
        print("  Aaron J Copley (Proofpoint), James Duarte (hash auto-check),")
        print("  Gurulhu (Base64), AndThenEnteredAlex (urlscan), Naveci (Cisco7, PhishTank),")
        print("  Ryan Benson / Obsidian Forensics (Unfurl), and many others.")
        print(" This modernised fork is maintained by Hilmand.")
    elif choice == "3":
        print(f" Current Version: {VERSION}")
    elif choice == "4":
        print(f"\n The sweep-soc Wiki can be found at: {WIKI_URL}")
    elif choice == "5":
        print(f"\n The sweep-soc Repo can be found at: {REPO_URL}")


# ------------------------------------------------------------------------- CLI
def interactive() -> None:
    show_banner()
    while True:
        main_menu()
        choice = prompt("\nSelect an option: ")
        try:
            if choice == "1":
                url_sanitise()
            elif choice == "2":
                while True:
                    decoder_menu()
                    sub = prompt("\nSelect an option: ")
                    if sub == "0":
                        break
                    {"1": proofpoint_decoder, "2": url_decoder, "3": safelinks_decoder,
                     "4": unshorten_url, "5": b64_decoder, "6": cisco7_decoder,
                     "7": unfurl_url}.get(sub, lambda: print(" Invalid option."))()
            elif choice == "3":
                rep_checker()
            elif choice == "4":
                while True:
                    dns_menu()
                    sub = prompt("\nSelect an option: ")
                    if sub == "0":
                        break
                    {"1": reverse_dns_lookup, "2": dns_lookup, "3": whois_lookup}.get(sub, lambda: print(" Invalid option."))()
            elif choice == "5":
                while True:
                    hash_menu()
                    sub = prompt("\nSelect an option: ")
                    if sub == "0":
                        break
                    {"1": hash_file_action, "2": hash_text_action, "3": hash_rating, "4": hash_and_check}.get(sub, lambda: print(" Invalid option."))()
            elif choice == "6":
                while True:
                    phishing_menu()
                    sub = prompt("\nSelect an option: ")
                    if sub == "0":
                        break
                    if sub == "1":
                        analyze_phish()
                    elif sub == "2":
                        analyze_email_input()
                    elif sub == "3":
                        email_template_gen()
                    elif sub == "4":
                        phishtank_module()
                    elif sub == "9":
                        hibp_lookup()
                    else:
                        print(" Invalid option.")
            elif choice == "7":
                urlscan_action()
            elif choice == "9":
                while True:
                    extras_menu()
                    sub = prompt("\nSelect an option: ")
                    if sub == "0":
                        break
                    extras(sub)
            elif choice == "0":
                print("Exiting sweep-soc... done")
                return
            else:
                print(" Invalid option.")
        except SystemExit:
            raise
        except Exception as exc:
            print(f" Error: {exc}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sweep-soc",
        description="The SOC Analyst's all-in-one CLI triage toolkit.",
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    parser.add_argument("--config", default="config.yaml", help="Config file path (default: config.yaml)")
    parser.add_argument("--sanitise", metavar="URL", help="Sanitise a URL for emails and exit")
    parser.add_argument("--decode-proofpoint", metavar="URL", help="Decode a Proofpoint URL and exit")
    parser.add_argument("--hash-text", metavar="TEXT", help="Print the MD5 hash of TEXT and exit")
    parser.add_argument("--whois", metavar="IP_OR_DOMAIN", help="WhoIs lookup and exit")
    args = parser.parse_args(argv)

    if args.version:
        print(f"sweep-soc {VERSION}")
        return 0

    load_config(args.config)

    if args.sanitise:
        print(decoders.sanitise_url(args.sanitise))
        return 0
    if args.decode_proofpoint:
        decoded = decoders.decode_proofpoint(args.decode_proofpoint)
        print(decoded if decoded else "No valid Proofpoint URL found.")
        return 0
    if args.hash_text:
        print(hashlib.md5(args.hash_text.encode("utf-8")).hexdigest())
        return 0
    if args.whois:
        whois_print(args.whois)
        return 0

    interactive()
    return 0


if __name__ == "__main__":
    sys.exit(main())
