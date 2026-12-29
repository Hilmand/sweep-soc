import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules import decoders, emailanalysis


def test_sanitise():
    assert decoders.sanitise_url("https://example.com/a.b") == "hxxps://example[.]com/a[.]b"
    assert decoders.sanitise_url("http://bad.example/x") == "hxxp://bad[.]example/x"


def test_decode_url_and_safelinks():
    assert decoders.decode_url("https%3A%2F%2Fexample.com%2Fa%20b") == "https://example.com/a b"
    sl = "https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com"
    assert decoders.decode_safelinks(sl) == "https://example.com"


def test_proofpoint_v1():
    # v1: u=<url-encoded>&k=
    url = "https://urldefense.proofpoint.com/v1/u=http%3A%2F%2Fexample.com%2Fphish&k=abc"
    assert decoders.decode_proofpoint(url) == "example.com/phish"


def test_proofpoint_v2():
    # v2: - and _ stand for % and / ; &d= terminator
    url = "https://urldefense.proofpoint.com/v2/u=https-3A__example.com_phish&d=xyz"
    assert decoders.decode_proofpoint(url) == "example.com/phish"


def test_proofpoint_v3():
    url = "https://urldefense.com/v3/__https://example.com/path__;abc"
    assert decoders.decode_proofpoint(url) == "https://example.com/path"


def test_proofpoint_not_found():
    assert decoders.decode_proofpoint("https://example.com/") is None


def test_base64():
    assert decoders.decode_base64("aGVsbG8=") == "hello"


def test_cisco7_roundtrip_known():
    # Known Cisco7 vector: 0822455D0A16 -> "cisco"
    assert decoders.decode_cisco7("0822455D0A16") == "cisco"


def test_parse_eml(tmp_path):
    eml = (
        "From: Alice <alice@evil.example>\r\n"
        "To: bob@corp.example\r\n"
        "Subject: Urgent invoice\r\n"
        "Date: Mon, 29 Dec 2026 10:00:00 +0000\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Please visit https://phish.example/login and reply to alice@evil.example "
        "from 203.0.113.9 urgently.\r\n"
    )
    path = tmp_path / "mail.eml"
    path.write_text(eml, encoding="utf-8")
    parsed = emailanalysis.parse_email_file(path)
    assert parsed.subject == "Urgent invoice"
    assert parsed.sender_email == "alice@evil.example"
    assert "https://phish.example/login" in parsed.links
    assert "alice@evil.example" in parsed.emails
    assert "203.0.113.9" in parsed.ips


def test_cli_flags(capsys):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "sweepsoc", Path(__file__).resolve().parent.parent / "sweep-soc.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["--version"]) == 0
    assert "sweep-soc 2.0.0" in capsys.readouterr().out
    assert mod.main(["--sanitise", "https://example.com/x"]) == 0
    assert "hxxps://example[.]com/x" in capsys.readouterr().out
    assert mod.main(["--hash-text", "hello"]) == 0
    # md5("hello")
    assert "5d41402abc4b2a76b9719d911017c592" in capsys.readouterr().out
