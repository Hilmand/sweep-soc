![sweep-soc banner](assets/banner.png)

# sweep-soc

**The SOC Analyst's all-in-one CLI triage toolkit** — automate the routine checks (URL defanging, Proofpoint/SafeLinks decoding, reputation, DNS/WhoIs, hashing, phishing-email analysis) so analysts can spend their time on deeper analysis.

`sweep-soc` is a modernised, rebranded successor to **Sooty 1.3.2** (Connor Jackson / TheresAFewConors). The interactive menu experience is kept; under the hood the dependencies, APIs, email parsing, and packaging are rebuilt for current Python.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?style=flat-square)](https://www.python.org/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-green.svg?style=flat-square)](https://github.com/Hilmand/sweep-soc/pulls)
[![Docker](https://img.shields.io/badge/Docker-Supported-blue)](https://www.docker.com/)

## Overview

sweep-soc performs as many routine SOC checks as possible from one menu: sanitise URLs for safe sharing, decode rewritten links, check reputation across VirusTotal / AbuseIPDB / BadIP's / Tor exit lists / IP blacklists, run DNS and WhoIs lookups, hash files and text, analyse phishing emails (`.eml` everywhere, legacy Outlook `.msg` on Windows), generate a phishing-response template, check URLs on PhishTank, submit URLs to urlscan.io, and look up breached accounts on HaveIBeenPwned.

## Contents

- [Features](#sweep-soc-can-currently)
- [Requirements & Installation](#requirements-and-installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Docker](#docker)
- [Development](#development)
- [Changelog](#changelog)
- [Credits](#credits)

## sweep-soc can currently:

- Sanitise URLs to be safe to send in emails (`https://` → `hxxps://`, `.` → `[.]`)
- Perform reverse DNS and DNS lookups, and WhoIs lookups (with domain→IP fallback)
- Perform reputation checks from:
  - [VirusTotal](https://www.virustotal.com) **API v3** (IPs, URLs, file hashes)
  - [BadIP's](https://www.badips.com/)
  - [AbuseIPDB](https://www.abuseipdb.com/)
  - Tor exit-node list (current bulk list)
- Identify potentially malicious / spam / bot IPs via blacklist feeds ([Botvrij.eu](https://botvrij.eu), [myip.ms](https://myip.ms), [Firehol](https://github.com/firehol/blocklist-ipsets) NiX Spam & Tor exits)
- Decode Proofpoint (v1/v2/v3), percent-encoded URLs, Office SafeLinks, Base64 strings, Cisco Type-7 passwords, and unfurl URLs (dfir-unfurl)
- Unshorten URLs (via unshorten.me)
- Hash files and text (MD5) and check hashes against VirusTotal
- Analyse phishing emails — **`.eml` on any OS** (stdlib parser) plus legacy **`.msg` via Outlook on Windows** — extracting headers, links (Proofpoint-decoded), email addresses and IPs
- Analyse email addresses and domain reputation via [EmailRep.io](https://emailrep.io), enriched with HaveIBeenPwned breach data
- Generate a dynamic phishing-response email template from the analysis
- Check URLs against [PhishTank](https://www.phishtank.com/) (online API or local database)
- Look up usernames/emails on [HaveIBeenPwned](https://haveibeenpwned.com/)
- Submit URLs to [urlscan.io](https://urlscan.io) and report verdicts

```
└── Main Menu
   ├── Sanitize URL for emails
   ├── Decoders
   │   ├── ProofPoint Decoder
   │   ├── URL Decoder
   │   ├── Office SafeLinks Decoder
   │   ├── URL Unshortener
   │   ├── Base64 Decoder
   │   ├── Cisco Password 7 Decoder
   │   └── Unfurl URL
   ├── Reputation Checker (IP / URL / email → dated report in output/)
   ├── DNS Tools (Reverse DNS, DNS, WhoIs)
   ├── Hashing Functions (file, text, VT check, hash+check)
   ├── Phishing Analysis
   │   ├── Analyze an Email (.eml/.msg)
   │   ├── Analyze an Email Address (EmailRep + HIBP)
   │   ├── Generate an Email Template
   │   ├── PhishTank URL check
   │   └── HaveIBeenPwned Lookup
   ├── URLScan.io lookup
   ├── Extras (About, Credits, Version, Wiki, GitHub)
   └── Exit
```

## Requirements and Installation

- Python 3.10 or newer
- Install dependencies: `pip install -r requirements.txt` (or `pip install .`)
- Run interactively: `python sweep-soc.py`
- Or use one-shot flags (see [Usage](#usage)) — handy for scripts and Docker.

Several features need free API keys; without them sweep-soc still runs, those checks simply report "not configured":

- [VirusTotal](https://developers.virustotal.com/reference)
- [AbuseIPDB](https://www.abuseipdb.com/api)
- [urlscan.io](https://urlscan.io/about-api/)
- [HaveIBeenPwned](https://haveibeenpwned.com/API/Key)
- [EmailRep.io](https://emailrep.io/key)
- [PhishTank](https://www.phishtank.com/api_info.php) (+ a unique app name)

## Usage

Interactive (default):

```bash
python sweep-soc.py
```

One-shot flags:

```bash
python sweep-soc.py --version
python sweep-soc.py --sanitise "https://example.com/login"
# -> hxxps://example[.]com/login

python sweep-soc.py --decode-proofpoint "https://urldefense.proofpoint.com/v2/u=..."
python sweep-soc.py --hash-text "hello"
python sweep-soc.py --whois 8.8.8.8
python sweep-soc.py --config path/to/config.yaml
```

Reports from the Reputation Checker and Email Analysis are saved under `output/<MM-DD-YYYY>/`.

## Configuration

Copy `example_config.yaml` to `config.yaml` and fill in your keys:

```yaml
VT_API_KEY: 'Enter VirusTotal API Key Here'
AB_API_KEY: 'Enter AbuseIPDB API Key Here'
URLSCAN_IO_KEY: 'Enter urlscan.io API Key Here'
HIBP_API_KEY: 'Enter HaveIBeenPwned API Key Here'
EMAILREP_API_KEY: 'Enter EmailRep.io API Key Here'

phishtank:
  appname: 'Enter Phishtank Application Name Here'
  api: 'Enter Phishtank API Key Here'
  download: False
```

`config.yaml` is git-ignored — never commit real keys. IP blacklist feeds are configured in `config/iplists.json`.

## Docker

```bash
docker build -t sweep-soc .
docker run --rm -it sweep-soc                  # interactive menu
docker run --rm sweep-soc --sanitise "https://example.com"
docker run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" -it sweep-soc
```

The image uses Python 3.12-slim, runs as a non-root user, and needs no tkinter/Outlook — `.eml` analysis works fully in containers.

## What's new vs. Sooty 1.3.2

| Area | Sooty 1.3.2 | sweep-soc 2.0.0 |
| --- | --- | --- |
| VirusTotal | v2 API (retired) | **API v3** for IPs, URLs and hashes |
| Email parsing | Outlook/win32com `.msg` only (Windows) | **`.eml` via stdlib on all platforms** + `.msg` on Windows |
| File picking | tkinter dialogs (breaks headless) | Path prompts (headless/SSH/Docker safe) |
| Dependencies | 2019–2021 pins, Python 3.7 Docker | Current `requirements.txt` + `pyproject.toml`, Python 3.12 Docker |
| Menus | Recursive (call-stack grows) | Loop-based REPL |
| Errors | Bare `except:` swallows failures | Targeted handling, explicit timeouts, graceful missing-key behaviour |
| Structure | One 1,231-line file + globals | `modules/` package (decoders, apiclients, emailanalysis, iplists, phishtank) + tests + CI |
| Identity | Sooty / TheresAFewConors / Tines | **sweep-soc by Hilmand** (see Credits) |

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest -q
ruff check .
```

Bug reports and feature requests: please open an issue using the templates. Pull requests are welcome.

## Changelog

#### Version 2.0.0 — The Modernisation Update (Hilmand)

- Rebranded Sooty → sweep-soc; new banner, menus, badges and repo links (`Hilmand/sweep-soc`)
- VirusTotal v2 → v3; refreshed Tor/BadIP's/urlscan/EmailRep/HIBP handling with timeouts
- Cross-platform `.eml` phishing analysis; `.msg` retained on Windows
- Headless-safe file prompts; loop-based menus; one-shot CLI flags (`--sanitise`, `--decode-proofpoint`, `--hash-text`, `--whois`, `--version`, `--config`)
- Updated dependencies, Python 3.12 Docker image (non-root), tests and GitHub Actions CI

#### Upstream Sooty history

- **1.3** — dynamic email templates, Docker, Unfurl
- **1.2** — phishing analysis (.msg), header/link/IP extraction, EmailRep enrichment
- **1.1** — reputation checker upgrades, HIBP, DNS/WhoIs, hashing + VirusTotal
- **1.0** — initial release: URL/Proofpoint decoders, reputation checker, URL sanitiser

## Roadmap

- Attachment analysis for phishing mails (hashes, macro indicators)
- MX-record and DKIM verification helpers
- PCAP analysis module
- "Case" mode: bundle a full triage into one dated report folder

## Credits

Original **Sooty** by **Connor Jackson ([@TheresAFewConors](https://github.com/TheresAFewConors))** and its contributors — including Aaron J Copley (Proofpoint decoder), James Duarte (hash auto-check), Gurulhu (Base64 decoder), AndThenEnteredAlex (urlscan.io), Naveci (Cisco-7, PhishTank, blacklists), Ryan Benson / Obsidian Forensics (Unfurl), Jenetiks, Nikosch86, MrMeeseeks2014, mrn42 (Docker), Nitin Mukesh, Sarthak, Lesander, mrpnkt, Paralax and others. This modernised fork is maintained by **Hilmand**.

sweep-soc is distributed under the **GNU GPL v3** (see `LICENSE`, which retains the original license text). Third-party services (VirusTotal, AbuseIPDB, urlscan.io, HaveIBeenPwned, EmailRep.io, PhishTank, BadIP's, unshorten.me) are used under their own terms — bring your own API keys.
