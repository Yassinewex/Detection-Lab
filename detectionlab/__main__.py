"""Command line: python -m detectionlab <command>."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import docs, engine, lab, report, soc
from .events import read

SAMPLE = engine.ROOT / "samples"


def _print(alerts):
    for a in alerts:
        print(f"{a.raised:%Y-%m-%d %H:%M:%S}  {a.level:<8}  {a.rule.title}  ({', '.join(a.techniques)})")
        for line in report.evidence(a, 1):
            print(f"{'':31}{line[:150]}")


def _summary(results):
    attacks = [r for r in results if r.expected]
    for r in results:
        if r.expected:
            state = "detected" if r.detected else "MISSED"
        else:
            state = "FALSE ALARM" if r.alerts else "quiet"
        print(f"{state:<12} {r.title}" + (f"  [{r.error}]" if r.error else "")
              + (f"  missing: {', '.join(r.missing)}" if r.missing else ""))
    seen = sum(r.detected for r in attacks)
    print(f"\n{seen} of {len(attacks)} attacks detected")
    return seen, len(attacks)


def _collection(args):
    return engine.load(engine.RULES, *(args.rules or []))


def _extra(args):
    """Rules added with --rules."""
    return engine.load(*args.rules).rules if args.rules else []


def detect(args):
    events = read(args.events)
    alerts = engine.detect(_collection(args), events)
    results = lab.simulation(args.run, alerts, _extra(args)) if args.run else []
    system = json.loads(Path(args.run).read_text(encoding="utf-8-sig"))["system"] if args.run else Path(args.events).name
    code = 0
    if results:
        seen, total = _summary(results)
        wrong = [r for r in results if (r.expected and not r.detected) or (not r.expected and r.alerts)]
        code = int(bool(wrong) and args.strict)
    else:
        _print(alerts)
        print(f"\n{len(alerts)} alerts in {len(events)} events")
    if args.report:
        print("Report:", report.save(args.report, alerts, len(events), results, system,
                                     "Harmless versions of known attacks, played on this computer."))
    if args.soc:
        token = os.environ.get("SOC_TOKEN") or sys.exit("Put your SOC token in the SOC_TOKEN environment variable.")
        print(soc.send(alerts, args.soc, token), "alerts sent to", args.soc)
    return code


def demo(args):
    args.events, args.run = SAMPLE / "events.json.gz", SAMPLE / "run.json"
    return detect(args)


def recorded(args):
    results = lab.recorded(_collection(args), args.folder, args.only)
    seen, _ = _summary(results)
    if args.json:
        saved = [{"file": r.name, "title": r.title, "detected": r.detected, "expected": r.expected,
                  "rules": sorted({a.rule.name for a in r.alerts})} for r in results]
        Path(args.json).write_text(json.dumps(saved, indent=1) + "\n", encoding="utf-8", newline="\n")
    return int(seen < args.minimum)


def check(args):
    problems = docs.problems(_collection(args), args.attack)
    print("\n".join(problems) or "All rules are valid and tested")
    return int(bool(problems))


def convert(args):
    print(docs.convert(engine.load(*(args.rules or [engine.RULES])), args.to))
    return 0


def pages(args):
    changed = docs.write(engine.load(), check=args.check)
    print("\n".join(f"Out of date: {c}" for c in changed) if args.check and changed else "Pages are up to date")
    return int(bool(changed) and args.check)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="detectionlab", description="Test Sigma rules on real Windows events.")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name, function, text):
        p = commands.add_parser(name, help=text, description=text)
        p.set_defaults(run_command=function)
        p.add_argument("--rules", action="append", metavar="FOLDER", help="use these rules too (for example those of Phishing-Analyzer)")
        return p

    d = add("demo", demo, "Try the rules on events recorded on a real Windows Server")
    e = add("detect", detect, "Run the rules on a file of events")
    e.add_argument("events", help=".json, .json.gz or .zip file")
    e.add_argument("--run", help="run.json of the simulation, to compare alerts with what was played")
    for p in (d, e):
        p.add_argument("--report", metavar="FILE", help="write an HTML report")
        p.add_argument("--soc", metavar="URL", help="send the alerts to the SOC platform")
        p.add_argument("--strict", action="store_true", help="fail if an attack is missed or if ordinary work raises an alert")
    r = add("recorded", recorded, "Run the rules on attacks recorded by other people (downloads about 46 MB)")
    r.add_argument("--only", default="", metavar="TEXT", help="only the files with this text in their name")
    r.add_argument("--folder", help="where to keep the files")
    r.add_argument("--json", metavar="FILE", help="save the results")
    r.add_argument("--minimum", type=int, default=0, metavar="N", help="fail if fewer attacks are detected")
    k = add("check", check, "Check the rules")
    k.add_argument("--attack", action="store_true", help="also look up the techniques in the official ATT&CK list (download)")
    c = add("convert", convert, "Translate the rules for another tool")
    c.add_argument("--to", choices=["splunk", "elastic"], required=True)
    g = add("pages", pages, "Write docs/DETECTIONS.md and the ATT&CK Navigator layer again")
    g.add_argument("--check", action="store_true", help="only say if they are out of date")
    args = parser.parse_args(argv)
    try:
        return args.run_command(args)
    except (OSError, ValueError, RuntimeError, engine.Unsupported) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
