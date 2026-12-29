"""Run Sigma rules on Windows events.

pySigma reads the rules, so their syntax is checked by the reference library.
This module only decides whether an event matches the condition it returns.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cache
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.types import SigmaCIDRExpression, SigmaCompareExpression, SigmaExists, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars

from .events import CATEGORIES, SERVICES, Event

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
GROUP = timedelta(minutes=5)          # the same rule on the same computer: one alert, not a hundred
LEVELS = ["informational", "low", "medium", "high", "critical"]


class Unsupported(Exception):
    """The rule uses a part of Sigma that this engine does not know."""


@dataclass
class Alert:
    rule: object
    host: str
    first: datetime
    last: datetime
    events: list[Event] = field(default_factory=list)
    raised: datetime | None = None    # when the rule reacted: for rules that count, later than the first event

    def __post_init__(self):
        self.raised = self.raised or self.first

    @property
    def level(self) -> str:
        return self.rule.level.name.lower() if self.rule.level else "medium"

    @property
    def techniques(self) -> list[str]:
        return techniques(self.rule)


def techniques(rule) -> list[str]:
    return [t.name.upper() for t in rule.tags if t.namespace == "attack" and re.fullmatch(r"t\d{4}(\.\d{3})?", t.name)]


def load(*folders: Path | str) -> SigmaCollection:
    """All rules of the given folders (default: rules/)."""
    files = sorted(f for d in (folders or (RULES,)) for f in ([Path(d)] if Path(d).is_file() else Path(d).rglob("*.yml")))
    if not files:
        raise FileNotFoundError("No rule found")
    collection = SigmaCollection.merge(
        [SigmaCollection.from_yaml(f.read_text(encoding="utf-8")) for f in files])
    collection.resolve_rule_references()
    return collection


@cache
def _pattern(value: tuple) -> re.Pattern:
    parts = []
    for part in value:
        if isinstance(part, str):
            parts.append(re.escape(part))
        elif part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            raise Unsupported(f"placeholder {part}")
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def _equals(actual, expected) -> bool:
    if isinstance(expected, SigmaExists):
        return (actual is not None) == bool(expected)
    if isinstance(expected, SigmaNull):
        return actual in (None, "", "-")
    if actual is None:
        return False
    if isinstance(expected, SigmaString):
        return _pattern(tuple(expected.s)).fullmatch(str(actual)) is not None
    if isinstance(expected, SigmaNumber):
        return str(actual).strip() == str(expected.number)
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for f in expected.flags:
            flags |= expected.sigma_to_python_flags[f]
        return re.search(str(expected.regexp), str(actual), flags) is not None
    if isinstance(expected, SigmaCompareExpression):
        try:
            number, limit = float(actual), float(expected.number.number)
        except ValueError:
            return False
        return {"LT": number < limit, "LTE": number <= limit, "GT": number > limit, "GTE": number >= limit}[expected.op.name]
    if isinstance(expected, SigmaCIDRExpression):
        import ipaddress
        try:
            return ipaddress.ip_address(str(actual).removeprefix("::ffff:")) in expected.network
        except ValueError:
            return False
    raise Unsupported(type(expected).__name__)


def matches(condition, event: Event) -> bool:
    if isinstance(condition, ConditionAND):
        return all(matches(c, event) for c in condition.args)
    if isinstance(condition, ConditionOR):
        return any(matches(c, event) for c in condition.args)
    if isinstance(condition, ConditionNOT):
        return not matches(condition.args[0], event)
    if isinstance(condition, ConditionFieldEqualsValueExpression):
        return _equals(event.get(condition.field), condition.value)
    raise Unsupported(type(condition).__name__)


def applies(rule, event: Event) -> bool:
    """Is this event of the kind the rule looks at?"""
    source = rule.logsource
    if source.category:
        if source.category not in CATEGORIES:
            raise Unsupported(f"category {source.category}")
        channel, ids = CATEGORIES[source.category]
        return event.channel == channel and event.event_id in ids
    if source.service not in SERVICES:
        raise Unsupported(f"service {source.service}")
    return event.channel == SERVICES[source.service]


def _group(rule, hits: list[Event]) -> list[Alert]:
    alerts, current = [], {}
    for e in hits:
        a = current.get(e.host.lower())
        if a and e.time - a.last <= GROUP:
            a.last = e.time
            a.events.append(e)
        else:
            current[e.host.lower()] = a = Alert(rule, e.host, e.time, e.time, [e])
            alerts.append(a)
    return alerts


def _correlate(rule: SigmaCorrelationRule, hits: dict) -> list[Alert]:
    """Rules that count: many events, or many different values, in a short time."""
    kind = rule.type.name.lower()
    if kind not in ("event_count", "value_count"):
        raise Unsupported(f"correlation {kind}")
    groups = defaultdict(list)
    for reference in rule.rules:
        for e in hits[id(reference.rule)]:
            key = tuple(str(e.get(f)).lower() for f in rule.group_by or [])
            groups[key].append(e)
    window, alerts = timedelta(seconds=rule.timespan.seconds), []
    needed = rule.condition.count + (rule.condition.op.name == "GT")
    for events in groups.values():
        events.sort(key=lambda e: e.time)
        recent: list[Event] = []
        open_alert = None
        for e in events:
            recent = [r for r in recent if e.time - r.time <= window] + [e]
            if open_alert and e.time - open_alert.last <= window:
                open_alert.last = e.time
                open_alert.events.append(e)
                continue
            field_name = rule.condition.fieldref
            field_name = field_name[0] if isinstance(field_name, list) else field_name
            total = len(recent) if kind == "event_count" else len({str(r.get(field_name)).lower() for r in recent})
            if total >= needed:
                open_alert = Alert(rule, e.host, recent[0].time, e.time, list(recent), e.time)
                alerts.append(open_alert)
    return alerts


def detect(collection: SigmaCollection, events: list[Event]) -> list[Alert]:
    """Alerts raised by the rules, oldest first."""
    simple = [r for r in collection.rules if not isinstance(r, SigmaCorrelationRule)]
    counting = [r for r in collection.rules if isinstance(r, SigmaCorrelationRule)]
    counted = {id(ref.rule) for r in counting if not r.generate for ref in r.rules}
    hits, alerts = {}, []
    for rule in simple:
        conditions = [c.parsed for c in rule.detection.parsed_condition]
        found = [e for e in events if applies(rule, e) and any(matches(c, e) for c in conditions)]
        hits[id(rule)] = found
        if id(rule) not in counted:
            alerts += _group(rule, found)
    for rule in counting:
        alerts += _correlate(rule, hits)
    return sorted(alerts, key=lambda a: (a.raised, str(a.rule.title)))
