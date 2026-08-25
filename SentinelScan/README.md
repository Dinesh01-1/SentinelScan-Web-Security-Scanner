# SentinelScan

**SentinelScan** is a Python-based passive web security assessment tool designed for authorized security testing, local labs, and internship/portfolio demonstration.

> **Ethical-use notice:** Only scan applications and systems you own or have explicit permission to assess. SentinelScan intentionally avoids exploit payloads, brute force, credential attacks, and destructive testing.

## Features

- Security header analysis
- Cookie flag analysis
- HTTPS/transport checks
- CORS wildcard detection
- Basic form/input surface discovery
- Passive information-disclosure indicators
- CWE references
- Explainable risk scoring
- JSON and HTML reports
- Unit tests with pytest
- Included local vulnerable demo application

## Architecture

```text
Target
  |
  v
HTTP Fetcher
  |
  +--> Header Analyzer
  +--> Cookie Analyzer
  +--> CORS Analyzer
  +--> Form Analyzer
  +--> Transport Analyzer
  +--> Disclosure Analyzer
             |
             v
        Risk Engine
             |
        +----+----+
        |         |
       JSON      HTML
```

## Installation

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the local demo

Terminal 1:

```bash
python vulnerable_app/app.py
```

Terminal 2:

```bash
python sentinel.py --url http://127.0.0.1:5000
```

Reports are generated in:

```text
reports/report.html
reports/report.json
```

## Run tests

```bash
pytest -q
```

## What SentinelScan does not do

This project intentionally does not:

- exploit vulnerabilities
- send SQL injection payloads
- send XSS payloads
- brute-force accounts
- bypass authentication
- scan arbitrary networks
- perform destructive actions

It is intended as a safe passive assessment and learning project.

## Example findings

Typical findings from the included demo:

- Missing Content-Security-Policy
- Missing X-Frame-Options
- Missing Referrer-Policy
- Insecure cookies
- Missing HttpOnly
- Missing SameSite
- Wildcard CORS
- Server/X-Powered-By disclosure
- Potential CSRF protection missing on a POST form
- Debug-information indicator

## Future enhancements

- TLS certificate inspection
- robots.txt analysis
- configurable scanning profiles
- SQLite result history
- Dockerized deployment
- PDF report export
- authenticated assessment mode for owned test applications
- GitHub Actions CI
- web dashboard

## Disclaimer

This software is for educational and authorized defensive security testing only.
