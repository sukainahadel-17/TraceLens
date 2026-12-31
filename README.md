# TraceLens
### Python Digital Forensics & SOC Log Triage Toolkit

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Stage](https://img.shields.io/badge/stage-educational%20MVP-f59e0b)
![Tests](https://img.shields.io/badge/tests-4%20unit%20tests-14b8a6)

> From digital evidence to explainable security alerts.

TraceLens is an offline Python project that connects **digital evidence integrity** with **SOC alert triage**. It hashes evidence files, parses synthetic authentication logs, creates an event timeline, and identifies repeated failed-login activity using an explainable detection rule.

## Pipeline

```text
JSONL evidence -> SHA-256 integrity hash -> UTC event normalization
       -> rolling-window detection (AUTH-001) -> timeline + JSON report
```

## Features available in v0.1
- SHA-256 evidence integrity hashing
- JSONL authentication-event parsing with timezone normalization
- Rolling-window failed-login detection grouped by source IP and host
- Chronological investigation timeline and JSON report
- Four unit tests and GitHub Actions workflow

## Quick start

Requires Python 3.10+.

```bash
python -m pip install -e .
tracelens samples/auth_events.jsonl --output report.json
python -m unittest discover -s tests -v
```

The sample contains synthetic events using reserved documentation IP addresses. The report identifies repeated failed logins as a triage signal, **not proof of an intrusion**.

## Input format

Each line is a JSON object with `timestamp`, `host`, `source_ip`, and `event_type`. Failed authentication events use `login_failed`.

## Repository layout

```text
src/tracelens/       Python parser, detection engine, and CLI
samples/             Synthetic authentication events
tests/               Unit tests
docs/                Project status and limitations
.github/workflows/   Automated test workflow
```

## Planned improvements (not implemented yet)

Windows/Linux native log importers, evidence chain-of-custody manifests, multiple detection rules, analyst dashboard, and HTML/PDF reports.

## Ethics and scope

Analyze only data you own or are authorized to handle. Never upload credentials or sensitive production logs. This is an educational MVP, not a production SIEM or a validated forensic acquisition tool.

**Portfolio skills:** Python, digital evidence integrity, event normalization, detection engineering, SOC triage, automated testing.
