"""Read Windows events and give every source the field names used by Sigma."""
from __future__ import annotations

import gzip
import json
import re
import zipfile
from datetime import UTC, datetime
from pathlib import Path

SYSMON = "microsoft-windows-sysmon/operational"
POWERSHELL = "microsoft-windows-powershell/operational"

# Sigma "category" -> (channel, event IDs)
CATEGORIES = {
    "process_creation": (SYSMON, {1}),
    "network_connection": (SYSMON, {3}),
    "image_load": (SYSMON, {7}),
    "create_remote_thread": (SYSMON, {8}),
    "raw_access_thread": (SYSMON, {9}),
    "process_access": (SYSMON, {10}),
    "file_event": (SYSMON, {11}),
    "registry_add": (SYSMON, {12}),
    "registry_set": (SYSMON, {13}),
    "wmi_event": (SYSMON, {19, 20, 21}),
    "dns_query": (SYSMON, {22}),
    "ps_script": (POWERSHELL, {4104}),
}
# Sigma "service" -> channel
SERVICES = {
    "security": "security",
    "system": "system",
    "sysmon": SYSMON,
    "powershell": POWERSHELL,
}
# Security event 4688 also records new processes, with other field names
NATIVE_PROCESS = {"newprocessname": "image", "parentprocessname": "parentimage", "subjectusername": "user"}


class Event:
    """One Windows event. Field names are not case sensitive."""

    __slots__ = ("fields", "channel", "event_id", "time", "host")

    def __init__(self, raw: dict):
        fields = {str(k).lower(): v for k, v in raw.items() if v is not None}
        data = fields.pop("data", None)
        if isinstance(data, dict):
            fields.update({str(k).lower(): v for k, v in data.items() if v is not None})
        if "provider_name" not in fields and "sourcename" in fields:      # name used by some log collectors
            fields["provider_name"] = fields["sourcename"]
        self.channel = str(fields.get("channel", "")).lower()
        self.event_id = _number(fields.get("eventid"))
        self.host = str(fields.get("computer") or fields.get("hostname") or fields.get("host") or "")
        self.time = _time(fields)
        self.fields = fields

    def get(self, name: str):
        return self.fields.get(name.lower())


def _number(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _time(fields: dict) -> datetime:
    """Time of the event in UTC. Sysmon's own time is the most precise."""
    for name in ("utctime", "timecreated", "@timestamp", "eventtime", "timestamp"):
        text = str(fields.get(name, "")).strip()
        match = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d{1,6})?\d*(Z|[+-]\d\d:?\d\d)?$", text)
        if match:
            day, clock, fraction, zone = match.groups()
            zone = "+00:00" if zone in (None, "Z") else zone
            zone = zone if ":" in zone else f"{zone[:3]}:{zone[3:]}"
            return datetime.fromisoformat(f"{day}T{clock}{(fraction or '.0').ljust(7, '0')}{zone}").astimezone(UTC)
    return datetime.fromtimestamp(0, UTC)


def _parse(text: str) -> list[dict]:
    text = text.lstrip("\ufeff").strip()
    if not text:
        return []
    if text[0] == "[":
        return [x for x in json.loads(text) if isinstance(x, dict)]
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def read(path: str | Path) -> list[Event]:
    """Events of a .json, .json.gz or .zip file (a list, or one event per line), oldest first."""
    path = Path(path)
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            names = [n for n in archive.namelist() if n.endswith(".json") and not n.startswith("__MACOSX")]
            raw = [e for n in names for e in _parse(archive.read(n).decode("utf-8", "replace"))]
    elif path.suffix == ".gz":
        raw = _parse(gzip.decompress(path.read_bytes()).decode("utf-8"))
    else:
        raw = _parse(path.read_text(encoding="utf-8"))
    return prepare([Event(r) for r in raw])


def prepare(events: list[Event]) -> list[Event]:
    """Sort events. Where a computer has no Sysmon, use event 4688 for new processes."""
    with_sysmon = {e.host.lower() for e in events if e.channel == SYSMON and e.event_id == 1}
    ready = list(events)
    for e in events:
        if e.channel == "security" and e.event_id == 4688 and e.host.lower() not in with_sysmon:
            fields = {NATIVE_PROCESS.get(k, k): v for k, v in e.fields.items()}
            ready.append(Event(fields | {"channel": SYSMON, "eventid": 1}))
    return sorted(ready, key=lambda e: e.time)
