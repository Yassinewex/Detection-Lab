"""Check the rules, translate them, and write the pages made from them."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.common import logsource_windows_ps_script
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, ChangeLogsourceTransformation
from sigma.validation import SigmaValidator

from . import engine, lab


def _sources() -> ProcessingPipeline:
    """Where Windows writes each kind of event."""
    scripts = [AddConditionTransformation({"EventID": 4104}), ChangeLogsourceTransformation(product="windows", service="powershell")]
    return sysmon_pipeline() + ProcessingPipeline(name="PowerShell scripts", priority=10, items=[
        ProcessingItem(t, rule_conditions=[logsource_windows_ps_script()]) for t in scripts])


PAGE = engine.ROOT / "docs" / "DETECTIONS.md"
LAYER = engine.ROOT / "docs" / "attack-navigator.json"
RESULTS = engine.ROOT / "samples" / "recorded.json"
TACTICS = {
    "initial-access": "Getting in", "execution": "Running code", "persistence": "Staying in",
    "privilege-escalation": "Getting more rights", "stealth": "Hiding",
    "defense-impairment": "Switching off the defences", "credential-access": "Stealing passwords",
    "discovery": "Looking around", "lateral-movement": "Moving to other computers",
    "command-and-control": "Talking to the outside", "impact": "Doing damage",
}


def alerting(collection: SigmaCollection) -> list:
    """Rules that raise alerts, without those that only feed a counting rule."""
    counting = [r for r in collection.rules if isinstance(r, SigmaCorrelationRule)]
    counted = {id(ref.rule) for r in counting for ref in r.rules}
    return [r for r in collection.rules if id(r) not in counted]


def tested() -> dict[str, dict[str, list[str]]]:
    """Rule name -> where it is tested."""
    where: dict[str, dict[str, list[str]]] = {}
    for s in lab.scenarios():
        for r in s["rules"]:
            where.setdefault(r, {"live": [], "recorded": []})["live"].append(s["title"])
    for s in lab.recordings()["recordings"]:
        for r in s["rules"]:
            where.setdefault(r, {"live": [], "recorded": []})["recorded"].append(s["title"])
    return where


def problems(collection: SigmaCollection, attack: bool = False) -> list[str]:
    """What is wrong with the rules, in words. attack: also look up the techniques in the official ATT&CK list (download)."""
    found = [f"{r.title}: {e}" for r in collection.rules for e in r.errors]
    skip = {"d3_fendtag"} | (set() if attack else {"attacktag"})      # these two download large lists
    validators = [v for n, v in InstalledSigmaPlugins.autodiscover().validators.items() if n not in skip]
    found += [f"{', '.join(str(r.title) for r in i.rules)}: {i.description}{f' ({i.tag})' if hasattr(i, 'tag') else ''}"
              for i in SigmaValidator(validators).validate_rules(collection)]
    where, names = tested(), {r.name for r in collection.rules}
    for r in alerting(collection):
        if not engine.techniques(r):
            found.append(f"{r.title}: no ATT&CK technique")
        if not r.custom_attributes.get("response"):
            found.append(f"{r.title}: no response written")
        if r.name not in where:
            found.append(f"{r.title}: not tested by a simulation or a recording")
    found += [f"Unknown rule in the lab: {n}" for n in where if n not in names]
    return found


def convert(collection: SigmaCollection, target: str) -> str:
    """Rules in the language of Splunk or of Elastic."""
    collection = copy.deepcopy(collection)       # the translation changes the rules
    if target == "splunk":
        backend, parts = SplunkBackend(_sources() + splunk_windows_pipeline()), []
        for rule in collection.rules:
            if rule in alerting(collection):
                parts.append(f"# {rule.title}\n" + "\n".join(_one(backend, collection, rule)))
        return "\n\n".join(parts)
    backend = LuceneBackend(_sources() + ecs_windows())       # Lucene cannot count: counting rules are left out
    return "\n\n".join(f"# {r.title}\n" + "\n".join(_one(backend, collection, r))
                       for r in alerting(collection) if not isinstance(r, SigmaCorrelationRule))


def _one(backend, collection, rule) -> list[str]:
    if isinstance(rule, SigmaCorrelationRule):
        needed = [ref.rule for ref in rule.rules]
        return backend.convert(SigmaCollection([*needed, rule]))[-1:]
    return backend.convert_rule(rule)


def _anchor(title: str) -> str:
    return re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")


def page(collection: SigmaCollection) -> str:
    rules, where = alerting(collection), tested()
    seen = {r["file"] for r in json.loads(RESULTS.read_text(encoding="utf-8")) if r["detected"]} if RESULTS.exists() else set()
    missed = {s["title"] for s in lab.recordings()["recordings"] if s["file"] not in seen}
    groups = {t: [r for r in rules if _tactic(r) == t] for t in TACTICS}
    out = ["# What the rules detect", "",
           "This page is written by `python -m detectionlab pages`, from the rules themselves.", ""]
    for tactic, title in TACTICS.items():
        if not groups[tactic]:
            continue
        out += [f"## {title}", ""]
        for r in groups[tactic]:
            links = ", ".join(f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)" for t in engine.techniques(r))
            tests = where.get(r.name, {"live": [], "recorded": []})
            lines = [f"{t} (live)" for t in tests["live"]]
            lines += [f"{t} (recorded{', **missed**' if t in missed else ''})" for t in tests["recorded"]]
            path = _file(r)
            out += [f"### {r.title}", "", str(r.description), "",
                    f"- **Level:** {r.level.name.lower()} · **ATT&CK:** {links} · **Rule:** [`{path}`](../{path})",
                    f"- **Can also be:** {'; '.join(r.falsepositives)}",
                    f"- **What to do:** {r.custom_attributes.get('response', '')}",
                    f"- **Tested with:** {'; '.join(lines)}", ""]
    return "\n".join(out)


def _tactic(rule) -> str:
    names = [t.name for t in rule.tags if t.namespace == "attack" and t.name in TACTICS]
    return names[0]


def _file(rule) -> str:
    base = rule.name.removesuffix("_burst")
    return next(f for f in engine.RULES.rglob("*.yml") if f.stem == base).relative_to(engine.ROOT).as_posix()


def layer(collection: SigmaCollection) -> str:
    """ATT&CK Navigator layer: open it on https://mitre-attack.github.io/attack-navigator/."""
    names: dict[str, list[str]] = {}
    for r in alerting(collection):
        for t in engine.techniques(r):
            names.setdefault(t, []).append(str(r.title))
    return json.dumps({
        "name": "Detection-Lab", "versions": {"attack": "20", "layer": "4.5", "navigator": "5.1.0"}, "domain": "enterprise-attack",
        "description": "Techniques with at least one tested rule",
        "techniques": [{"techniqueID": t, "score": len(n), "comment": "; ".join(n), "color": "#2f81f7"} for t, n in sorted(names.items())],
        "hideDisabled": False, "selectTechniquesAcrossTactics": True}, indent=1) + "\n"


def write(collection: SigmaCollection, check: bool = False) -> list[str]:
    """Write the pages. Returns those that changed."""
    changed = []
    for path, text in ((PAGE, page(collection)), (LAYER, layer(collection))):
        old = Path(path).read_text(encoding="utf-8") if path.exists() else ""
        if old != text:
            changed.append(path.relative_to(engine.ROOT).as_posix())
            if not check:
                path.write_text(text, encoding="utf-8", newline="\n")
    return changed
