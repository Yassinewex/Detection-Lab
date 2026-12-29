"""The engine reads Sigma as it should."""
import json
import re
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from sigma.collection import SigmaCollection

from detectionlab import docs, engine, events, lab, report, soc
from detectionlab.__main__ import main

START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


def rule(detection, source="category: process_creation"):
    return SigmaCollection.from_yaml(
        f"title: Test\nname: test\nstatus: test\nlevel: high\nlogsource:\n    product: windows\n    {source}\ndetection:\n{detection}\n")


def process(seconds=0, host="PC1", **fields):
    return events.Event({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": host,
                         "TimeCreated": (START + timedelta(seconds=seconds)).isoformat(), **fields})


def failed(seconds, user, ip="10.0.0.9"):
    return events.Event({"Channel": "Security", "EventID": 4625, "Computer": "PC1", "TargetUserName": user, "IpAddress": ip,
                         "TimeCreated": (START + timedelta(seconds=seconds)).isoformat()})


@pytest.mark.parametrize(("detection", "fields", "expected"), [
    (r"    s: {Image|endswith: '\cmd.exe'}", {"Image": r"C:\Windows\System32\CMD.EXE"}, True),
    (r"    s: {Image|endswith: '\cmd.exe'}", {"Image": r"C:\cmd.exe.txt"}, False),
    ("    s: {CommandLine|contains|all: [' a ', ' b ']}", {"CommandLine": "x a b"}, False),
    ("    s: {CommandLine|contains|all: ['a', 'b']}", {"CommandLine": "xbya"}, True),
    ("    s: {CommandLine|contains: ['a', 'b']}", {"CommandLine": "zzb"}, True),
    ("    s: {CommandLine|re: '^x\\d+$'}", {"CommandLine": "x42"}, True),
    ("    s: {CommandLine|re: '^x\\d+$'}", {"CommandLine": "X42"}, False),
    ("    s: {CommandLine|re|i: '^x\\d+$'}", {"CommandLine": "X42"}, True),
    ("    s: {IntegrityLevel: 7}", {"IntegrityLevel": "7"}, True),
    ("    s: {Size|gte: 10}", {"Size": "9"}, False),
    ("    s: {Size|gte: 10}", {"Size": "11"}, True),
    ("    s: {Ip|cidr: '10.0.0.0/8'}", {"Ip": "::ffff:10.2.3.4"}, True),
    ("    s: {Ip|cidr: '10.0.0.0/8'}", {"Ip": "-"}, False),
    ("    s: {User|exists: true}", {}, False),
    ("    s: {User: null}", {"User": "-"}, True),
    ("    s: {CommandLine: 'a?c*'}", {"CommandLine": "abcdef"}, True),
    ("    s: {CommandLine: 'a.c'}", {"CommandLine": "abc"}, False),
])
def test_values(detection, fields, expected):
    found = engine.detect(rule(detection + "\n    condition: s"), [process(**fields)])
    assert bool(found) is expected


def test_not_and_one_of():
    r = rule("    s: {Image: a}\n    filter_1: {User: x}\n    filter_2: {User: y}\n    condition: s and not 1 of filter_*")
    assert len(engine.detect(r, [process(Image="a", User="z")])) == 1
    assert engine.detect(r, [process(Image="a", User="Y")]) == []


def test_a_rule_only_sees_its_own_kind_of_event():
    r = rule("    s: {EventID: 1}\n    condition: s", "service: security")
    assert engine.detect(r, [process()]) == []


def test_unknown_parts_are_refused_and_not_ignored():
    with pytest.raises(engine.Unsupported):
        engine.detect(rule("    s: {A: b}\n    condition: s", "category: driver_load"), [process()])


def test_same_alert_is_grouped_by_computer():
    r = rule("    s: {Image: a}\n    condition: s")
    found = engine.detect(r, [process(0, Image="a"), process(60, Image="a"), process(2000, Image="a"), process(1, "PC2", Image="a")])
    assert [(a.host, len(a.events)) for a in found] == [("PC1", 2), ("PC2", 1), ("PC1", 1)]


@pytest.fixture(scope="module")
def rules():
    return engine.load()


def names(alerts):
    return {a.rule.name for a in alerts}


def test_guessing_needs_six_failures_in_five_minutes(rules):
    assert names(engine.detect(rules, [failed(i, "sara") for i in range(5)])) == set()
    assert names(engine.detect(rules, [failed(i * 70, "sara") for i in range(8)])) == set()
    found = engine.detect(rules, [failed(i, "sara") for i in range(8)])
    assert names(found) == {"brute_force_burst"}
    assert len(found) == 1 and len(found[0].events) == 8
    assert found[0].raised == START + timedelta(seconds=5)


def test_spray_needs_five_accounts_from_one_address(rules):
    assert names(engine.detect(rules, [failed(i, f"u{i}") for i in range(5)])) == {"password_spray_burst"}
    assert names(engine.detect(rules, [failed(i, f"u{i}", f"10.0.0.{i}") for i in range(5)])) == set()


def test_event_4688_replaces_sysmon_only_where_it_is_missing():
    native = {"Channel": "Security", "EventID": 4688, "TimeCreated": START.isoformat(), "NewProcessName": "a", "ParentProcessName": "b"}
    r = rule("    s: {Image: a, ParentImage: b}\n    condition: s")
    assert len(engine.detect(r, events.prepare([events.Event(native | {"Computer": "OLD"})]))) == 1
    both = [events.Event(native | {"Computer": "PC1"}), process(Image="a", ParentImage="b")]
    assert len(engine.detect(r, events.prepare(both))[0].events) == 1


def test_files_lists_and_lines(tmp_path):
    item = {"EventID": 1, "Channel": "x", "TimeCreated": "2026-01-05T10:00:00.1234567+01:00"}
    (tmp_path / "a.json").write_text("\ufeff" + json.dumps([item]), encoding="utf-8")
    (tmp_path / "b.json").write_text(json.dumps(item) + "\n" + json.dumps(item), encoding="utf-8")
    with zipfile.ZipFile(tmp_path / "c.zip", "w") as z:
        z.writestr("d.json", json.dumps(item))
        z.writestr("__MACOSX/._d.json", b"\x00\x05")
    assert [len(events.read(tmp_path / n)) for n in ("a.json", "b.json", "c.zip")] == [1, 2, 1]
    assert events.read(tmp_path / "a.json")[0].time == datetime(2026, 1, 5, 9, 0, 0, 123456, UTC)


def test_rules_are_valid_and_pages_up_to_date(rules):
    assert docs.problems(rules) == []
    assert docs.write(rules, check=True) == []


def test_the_lab_saves_every_event_that_the_rules_read():
    script = (engine.ROOT / "lab" / "Export-Events.ps1").read_text(encoding="utf-8")
    saved = {m[1].lower(): {int(n) for n in re.findall(r"\d+", m[2])} for m in re.finditer(r"'([^']+)'\s*= ([\d, ]+)", script)}
    for channel, ids in events.CATEGORIES.values():
        assert ids <= saved[channel.lower()]
    for file in engine.RULES.rglob("*.yml"):
        for part in yaml.safe_load_all(file.read_text(encoding="utf-8")):
            service = part.get("logsource", {}).get("service")
            if service:
                found = [d["EventID"] for d in part["detection"].values() if isinstance(d, dict) and "EventID" in d]
                assert {n for f in found for n in (f if isinstance(f, list) else [f])} <= saved[events.SERVICES[service].lower()], file.name


@pytest.mark.parametrize(("target", "script_event"), [("splunk", "EventCode=4104"), ("elastic", "event.code:4104")])
def test_every_rule_can_be_translated(rules, target, script_event):
    text = docs.convert(rules, target)
    for r in docs.alerting(rules):
        if target == "splunk" or hasattr(r, "detection"):
            assert f"# {r.title}\n" in text
    assert script_event in text


def test_demo_finds_every_attack_and_ordinary_work_is_quiet(tmp_path, capsys):
    assert main(["demo", "--strict", "--report", str(tmp_path / "r.html")]) == 0
    text = capsys.readouterr().out
    assert "MISSED" not in text and "FALSE ALARM" not in text
    assert "attacks detected" in (tmp_path / "r.html").read_text(encoding="utf-8")


def test_a_missing_file_gives_a_clear_message(capsys):
    assert main(["detect", "nothing.json"]) == 2
    assert "nothing.json" in capsys.readouterr().err


def test_report_escapes_what_comes_from_the_logs():
    alerts = engine.detect(rule("    s: {Image: a}\n    condition: s"), [process(Image="a", CommandLine="<script>alert(1)</script>")])
    assert "<script>" not in report.build(alerts, 1)


def test_soc_alert_format(rules):
    sent = soc.to_soc(engine.detect(rules, [failed(i, f"u{i}") for i in range(6)])[0])
    assert (sent["gravite"], sent["mitre"], sent["ip"], sent["equipement"]) == ("elevee", "T1110.003", "10.0.0.9", "PC1")
    assert len(sent["regle"]) <= 40


def test_every_simulation_is_described_and_the_other_way_round():
    files = {f.stem for f in (lab.LAB / "simulations").glob("*.ps1")}
    assert files == {s["id"] for s in lab.scenarios()}
