"""Email parsing for sweep-soc.

Modernised from Sooty's Outlook/win32com-only .msg handling: .eml files are
parsed with the Python standard library on every platform. Legacy Outlook
.msg files still work on Windows when pywin32 is installed.
"""
from __future__ import annotations

import email.parser
import email.policy
import re
from dataclasses import dataclass, field
from pathlib import Path

from modules.decoders import decode_proofpoint

_URL_RE = r"((?:www\.|https?://)(?:www\.)?[^\s\"'<>]+)"
_EMAIL_RE = r"([\w0-9._-]+@[\w0-9._-]+\.[\w0-9_-]+)"
_IP_RE = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"


@dataclass
class ParsedEmail:
    sender_name: str = ""
    sender_email: str = ""
    to: str = ""
    cc: str = ""
    subject: str = ""
    sent_on: str = ""
    body: str = ""
    links: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)


def _extract(body: str) -> tuple[list[str], list[str], list[str]]:
    links: list[str] = []
    for match in re.findall(_URL_RE, body, re.MULTILINE | re.IGNORECASE):
        candidate = match if isinstance(match, str) else match[0]
        decoded = decode_proofpoint(candidate)
        links.append(decoded if decoded else candidate)
    emails = list(dict.fromkeys(re.findall(_EMAIL_RE, body, re.MULTILINE | re.IGNORECASE)))
    ips = list(dict.fromkeys(re.findall(_IP_RE, body)))
    # De-duplicate links while preserving order
    links = list(dict.fromkeys(links))
    return links, emails, ips


def parse_eml(path: str | Path) -> ParsedEmail:
    """Parse an .eml file with the standard library."""
    with open(path, "rb") as fh:
        msg = email.parser.BytesParser(policy=email.policy.default).parse(fh)

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body = part.get_payload(decode=True).decode(
                    part.get_content_charset() or "utf-8", errors="replace"
                )
                break
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")

    links, emails, ips = _extract(body)
    parsed = ParsedEmail(
        sender_name=str(msg.get("From", "")),
        sender_email=str(msg.get("From", "")),
        to=str(msg.get("To", "")),
        cc=str(msg.get("Cc", "")),
        subject=str(msg.get("Subject", "")),
        sent_on=str(msg.get("Date", "")),
        body=body,
        links=links,
        emails=emails,
        ips=ips,
        headers={k: str(v) for k, v in msg.items()},
    )
    # Normalise sender_email to the bare address when present
    m = re.search(_EMAIL_RE, parsed.sender_email)
    if m:
        parsed.sender_email = m.group(1)
    return parsed


def parse_msg_windows(path: str | Path) -> ParsedEmail:
    """Parse a legacy Outlook .msg via pywin32 (Windows only)."""
    import win32com.client  # type: ignore[import-not-found]

    outlook = win32com.client.Dispatch("Outlook.Application").GetNamespace("MAPI")
    msg = outlook.OpenSharedItem(str(path))
    body = str(msg.Body or "")
    links, emails, ips = _extract(body)
    return ParsedEmail(
        sender_name=str(msg.SenderName or ""),
        sender_email=str(msg.SenderEmailAddress or ""),
        to=str(msg.To or ""),
        cc=str(msg.CC or ""),
        subject=str(msg.Subject or ""),
        sent_on=str(msg.SentOn or ""),
        body=body,
        links=links,
        emails=emails,
        ips=ips,
    )


def parse_email_file(path: str | Path) -> ParsedEmail:
    """Dispatch on file type: .eml everywhere, .msg on Windows via Outlook."""
    suffix = Path(path).suffix.lower()
    if suffix == ".msg":
        return parse_msg_windows(path)
    return parse_eml(path)
