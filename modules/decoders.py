"""URL decoders and sanitiser for sweep-soc.

Modernised from Sooty 1.3.2: pure functions (no global state), plus the
original Proofpoint v1/v2/v3, SafeLinks, URL, Base64 and Cisco-7 logic.
"""
from __future__ import annotations

import base64
import html
import re
import urllib.parse

_CISCO_KEY = [
    0x64, 0x73, 0x66, 0x64, 0x3B, 0x6B, 0x66, 0x6F, 0x41,
    0x2C, 0x2E, 0x69, 0x79, 0x65, 0x77, 0x72, 0x6B, 0x6C,
    0x64, 0x4A, 0x4B, 0x44, 0x48, 0x53, 0x55, 0x42,
]


def sanitise_url(url: str) -> str:
    """Defang a URL so it is safe to paste into an email/ticket."""
    out = url.strip()
    out = re.sub(r"https://", "hxxps://", out, flags=re.IGNORECASE)
    out = re.sub(r"http://", "hxxp://", out, flags=re.IGNORECASE)
    out = out.replace(".", "[.]")
    return out


def decode_proofpoint(rewritten_url: str) -> str | None:
    """Decode a Proofpoint urldefense link (v1, v2 or v3). Returns None if
    the input is not a recognisable Proofpoint URL."""
    m = re.search(r"urldefense\.proofpoint\.com/v1/(?:u=)(.+?)&k=", rewritten_url)
    if m:
        decoded = html.unescape(urllib.parse.unquote(m.group(1)))
        return re.sub(r"^https?://", "", decoded)

    m = re.search(r"urldefense\.proofpoint\.com/v2/(?:u=)(.+?)&[dc]=", rewritten_url)
    if m:
        translated = m.group(1).translate(str.maketrans("-_", "%/"))
        decoded = html.unescape(urllib.parse.unquote(translated))
        return re.sub(r"^https?://", "", decoded)

    m = re.search(r"urldefense\.com/v3/__(?P<url>.+?)__;", rewritten_url)
    if m:
        url = m.group("url")
        if re.search(r"\*(\*.)?", url):
            url = re.sub(r"\*", "+", url)
        return url

    return None


def decode_url(url: str) -> str:
    return urllib.parse.unquote(url.strip())


def decode_safelinks(url: str) -> str:
    decoded = urllib.parse.unquote(url.strip())
    return decoded.replace(
        "https://nam02.safelinks.protection.outlook.com/?url=", ""
    )


def decode_base64(value: str) -> str:
    """Decode a Base64 string to text. Raises ValueError on bad input."""
    raw = base64.b64decode(value.strip(), validate=True)
    return raw.decode("utf-8", errors="replace")


def decode_cisco7(password: str) -> str:
    """Decode a Cisco Type-7 password. Raises ValueError on bad input."""
    pw = password.strip()
    if len(pw) < 3:
        raise ValueError("Cisco7 password too short")
    index = int(pw[:2], 16)
    pw_text = pw[2:]
    if len(pw_text) % 2:
        raise ValueError("Cisco7 password has odd length")
    if index + len(pw_text) // 2 > len(_CISCO_KEY):
        raise ValueError("Cisco7 start index out of range")
    chars = []
    for i in range(0, len(pw_text), 2):
        chars.append(chr(_CISCO_KEY[index + i // 2] ^ int(pw_text[i:i + 2], 16)))
    return "".join(chars)


def unfurl_url(url: str) -> str:
    """Unfurl a URL using dfir-unfurl. Raises ImportError if unavailable."""
    from unfurl import core  # optional dependency, imported lazily

    instance = core.Unfurl()
    instance.add_to_queue(data_type="url", key=None, value=url)
    instance.parse_queue()
    return instance.generate_text_tree()
