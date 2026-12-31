<div align="center">

# TraceLens
### Python Digital Forensics & SOC Log Analysis Toolkit

**From digital evidence to explainable security alerts.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Stage](https://img.shields.io/badge/Stage-Educational%20MVP-14b8a6)
![CI](https://github.com/sukainahadel-17/TraceLens/actions/workflows/tests.yml/badge.svg)

**Created by Sukainah Al Talib**

[**▶ Try the Interactive Demo**](https://sukainahadel-17.github.io/TraceLens/) · [**Source Code**](https://github.com/sukainahadel-17/TraceLens)

</div>

---

## Overview

TraceLens is a Python-based **offline digital forensics and SOC triage toolkit**. It analyzes authentication logs, verifies evidence integrity using SHA-256, identifies repeated failed logins, and generates investigation reports.

The project connects Python programming, digital forensics, and entry-level SOC investigation workflows. It currently uses **synthetic, authorized demonstration data**.

## Investigation pipeline

```text
JSONL authentication logs
          |
          v
  SHA-256 evidence hash
          |
          v
 Parse & normalize to UTC
          |
          v
 Failed-login detection (AUTH-001)
          |
          +----> JSON report
          |
          +----> Offline HTML dashboard
                  |-- Events analyzed
                  |-- Detection findings
                  |-- Evidence integrity
                  |-- Forensic timeline
```

## Implemented features

| Capability | Implementation |
|---|---|
| Evidence integrity | SHA-256 hash of the input evidence file |
| Log analysis | JSONL authentication events with UTC normalization |
| Detection | Five failed logins from the same IP and host within ten minutes (configurable in CLI) |
| Investigation timeline | Chronologically sorted events |
| Reporting | JSON export and standalone offline HTML dashboard |
| Validation | Automated unit tests with GitHub Actions |

**Example result:** The synthetic sample contains **7 events**, **6 failed logins**, and **1 detection alert**.

## Browser demo

**[Launch TraceLens Interactive Demo](https://sukainahadel-17.github.io/TraceLens/)** — Explore two synthetic authentication-log cases, inspect findings and timelines, and export sample JSON. No installation required.

The browser demo is a standalone JavaScript visualization with built-in synthetic examples. **It does not execute the Python analyzer or accept live log uploads.** The local Python toolkit below performs evidence hashing and log analysis.

## Run locally (Windows / macOS / Linux)

Requires **Python 3.10+**. Download or clone this repository, then open a terminal **inside the extracted project folder**.

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

Generate a JSON report:

```bash
python -m tracelens.cli samples/auth_events.jsonl --output report.json
```

Generate the HTML investigation dashboard:

```bash
python scripts/generate_dashboard.py samples/auth_events.jsonl --output tracelens-report.html
```

Open `tracelens-report.html` in your browser. On Windows, you can run `start tracelens-report.html`.

> **Note:** This is an offline, generated HTML report, not a live SOC platform. The dashboard displays findings from the provided file; it does not monitor networks continuously.

## Project structure

```text
src/tracelens/core.py         Evidence hashing, parsing and detection
src/tracelens/cli.py          Command-line JSON report
src/tracelens/dashboard.py    Offline HTML investigation report
scripts/generate_dashboard.py Dashboard generation entry point
samples/auth_events.jsonl     Synthetic demonstration data
tests/                        Unit tests
.github/workflows/tests.yml   Continuous integration
docs/PROJECT_STATUS.md        Scope and limitations
docs/index.html               Interactive browser demo (synthetic examples)
```

## Detection methodology

**AUTH-001** groups failed authentication events by source IP and host, then checks a rolling time window. It raises an alert when the threshold is met. This is a **triage signal**, not proof of compromise: legitimate user mistakes and automation can also trigger repeated failures.

## Roadmap

- [ ] Native Windows Event Log and Linux authentication log importers
- [ ] Evidence manifest and chain-of-custody workflow
- [ ] Additional explainable detection rules
- [x] Standalone browser demo with two synthetic case selections
- [ ] Interactive Python-backed dashboard with case filtering
- [ ] Exportable analyst case reports

These features are **planned, not implemented**.

## Ethics and limitations

Use only data you own or are authorized to analyze. Do not upload credentials, real user data, or sensitive logs to public repositories. This project is an educational prototype and is not a validated forensic acquisition suite or production SIEM.

## Author

**Sukainah Al Talib** — Cybersecurity student interested in **Python, Digital Forensics, and SOC Analysis**.

[GitHub Profile](https://github.com/sukainahadel-17) · [LinkedIn](https://www.linkedin.com/in/sukainah-talib129/)

---

*Built to demonstrate practical, explainable security analysis—not just a dashboard mockup.*
