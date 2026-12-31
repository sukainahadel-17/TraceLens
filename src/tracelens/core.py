import hashlib
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()

def parse_events(path: Path) -> list[dict]:
    events = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            ts = datetime.fromisoformat(obj["timestamp"].replace("Z", "+00:00"))
            if ts.tzinfo is None:
                raise ValueError("timezone required")
            events.append({"timestamp": ts.astimezone(timezone.utc), "host": str(obj["host"]), "source_ip": str(obj["source_ip"]), "event_type": str(obj["event_type"])})
        except (KeyError, ValueError, TypeError) as exc:
            raise ValueError(f"Invalid event on line {number}: {exc}") from exc
    return sorted(events, key=lambda event: event["timestamp"])

def detect_failed_logins(events: list[dict], threshold: int = 5, window_minutes: int = 10) -> list[dict]:
    if threshold < 1 or window_minutes < 1:
        raise ValueError("threshold and window must be positive")
    groups = defaultdict(list)
    for event in events:
        if event["event_type"] == "login_failed":
            groups[(event["host"], event["source_ip"])].append(event["timestamp"])
    alerts = []
    for (host, ip), times in groups.items():
        times.sort()
        start = 0
        for end, current in enumerate(times):
            while current - times[start] > timedelta(minutes=window_minutes):
                start += 1
            if end - start + 1 >= threshold:
                alerts.append({"rule": "AUTH-001", "host": host, "source_ip": ip, "count": end - start + 1, "first_seen": times[start].isoformat(), "last_seen": current.isoformat(), "reason": "Repeated failed logins within the time window"})
                break
    return alerts

def investigate(path: Path, threshold: int = 5, window_minutes: int = 10) -> dict:
    events = parse_events(path)
    return {"tool": "TraceLens", "version": "0.1.0", "evidence": {"filename": path.name, "sha256": sha256_file(path), "event_count": len(events)}, "alerts": detect_failed_logins(events, threshold, window_minutes), "timeline": [{**event, "timestamp": event["timestamp"].isoformat()} for event in events], "disclaimer": "Alerts require analyst validation."}
