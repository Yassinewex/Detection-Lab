"""Compare the alerts with what really happened: our simulations, and attacks recorded by others."""
from __future__ import annotations

import hashlib
import json
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from . import engine
from .events import read

LAB = engine.ROOT / "lab"
SECOND = timedelta(seconds=1)


@dataclass
class Result:
    """One attack, and whether the expected rules reacted."""

    title: str
    expected: list[str]
    alerts: list[engine.Alert]
    error: str | None = None
    name: str = ""
    missing: list[str] = field(init=False)

    def __post_init__(self):
        seen = {a.rule.name for a in self.alerts}
        self.missing = [r for r in self.expected if r not in seen]

    @property
    def detected(self) -> bool:
        return not self.missing and not self.error


def scenarios() -> list[dict]:
    return yaml.safe_load((LAB / "scenarios.yml").read_text(encoding="utf-8"))


def recordings() -> dict:
    return yaml.safe_load((LAB / "recordings.yml").read_text(encoding="utf-8"))


def simulation(run_file: Path | str, alerts: list[engine.Alert], feed=()) -> list[Result]:
    """Give each alert to the simulation that was running at that time.

    feed: rules made by Phishing-Analyzer, expected when the link is clicked or the attachment opened.
    """
    run = json.loads(Path(run_file).read_text(encoding="utf-8-sig"))
    known, results = {s["id"]: s for s in scenarios()}, []
    for step in run["steps"]:
        start, end = (datetime.fromisoformat(step[k].replace("Z", "+00:00")) for k in ("start", "end"))
        mine = [a for a in alerts if start - SECOND <= a.raised < end]
        s = known[step["id"]]
        expected = s["rules"] + [r.name for r in feed if s.get("feed") and r.logsource.category == s["feed"]]
        if s.get("feed") and not expected:       # the link, without the rule made from the email
            continue
        results.append(Result(s["title"], expected, mine, step.get("error"), step["id"]))
    return results


def _download(url: str, sha256: str | None, folder: Path) -> Path:
    path = folder / hashlib.sha256(url.encode()).hexdigest()[:16]
    path = path.with_suffix(".zip")
    if not path.exists():
        with urllib.request.urlopen(url, timeout=120) as answer:      # noqa: S310 (address fixed in recordings.yml)
            path.write_bytes(answer.read())
    found = hashlib.sha256(path.read_bytes()).hexdigest()
    if sha256 and found != sha256:
        path.unlink()
        raise ValueError(f"{url}: the file is not the expected one ({found})")
    return path


def recorded(collection, folder: Path | None = None, only: str = "") -> list[Result]:
    """Download each recording and run every rule on it."""
    config = recordings()
    items = [r for r in config["recordings"] if only in r["file"]]
    folder = Path(folder or Path(tempfile.gettempdir()) / "detection-lab")
    folder.mkdir(parents=True, exist_ok=True)

    with ThreadPoolExecutor(6) as pool:
        files = list(pool.map(lambda r: _download(config["source"] + r["file"], r.get("sha256"), folder), items))
    return [Result(r["title"], r["rules"], engine.detect(collection, read(f)), name=r["file"])
            for r, f in zip(items, files, strict=True)]
