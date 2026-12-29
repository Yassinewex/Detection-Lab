"""HTML report: what was played, what was seen, what was missed."""
from __future__ import annotations

from datetime import UTC, datetime
from html import escape
from pathlib import Path

from .engine import LEVELS, Alert
from .lab import Result

SHOWN = ("commandline", "imagepath", "targetobject", "details", "scriptblocktext", "queryname", "targetusername",
         "membersid", "ipaddress", "sourceimage", "targetimage", "grantedaccess", "destination", "servicename")

CSS = """
:root{--bg:#f5f7fa;--card:#fff;--ink:#16202c;--soft:#536273;--line:#dde4ec;--ok:#12734a;--okbg:#e2f4ea;--no:#a92a2a;--nobg:#fbe6e4;
--critical:#8f1d3f;--high:#b03a1e;--medium:#8a5a00;--low:#3c5f86}
@media(prefers-color-scheme:dark){:root{--bg:#0e151e;--card:#161f2b;--ink:#e8eef5;--soft:#9dadbf;--line:#28364a;--ok:#5fd39b;--okbg:#12342a;
--no:#ff9a90;--nobg:#3d1f22;--critical:#ff8fb0;--high:#ffa183;--medium:#f0c05a;--low:#93bdea}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
main{max-width:1060px;margin:0 auto;padding:36px 20px 64px}h1{font-size:28px;margin:0 0 4px}h2{font-size:20px;margin:40px 0 12px}
p{margin:0;color:var(--soft)}.sum{display:flex;flex-wrap:wrap;gap:12px 44px;margin:26px 0 0;padding:20px 24px;background:var(--card);border:1px solid var(--line);border-radius:10px}
.sum b{display:block;font-size:30px;line-height:1.2;font-variant-numeric:tabular-nums}.sum span{color:var(--soft);font-size:14px}
.box{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow-x:auto}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:11px 16px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
th{font-size:13px;color:var(--soft);font-weight:600}td:first-child{font-weight:600}.st{white-space:nowrap;padding:2px 10px;border-radius:20px;font-size:13px;font-weight:600}
.ok{color:var(--ok);background:var(--okbg)}.no{color:var(--no);background:var(--nobg)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:0 0 8px}summary{cursor:pointer;padding:12px 16px;display:flex;gap:14px;align-items:baseline;flex-wrap:wrap}
summary b{flex:1 1 300px}summary time,.meta{color:var(--soft);font-size:14px}.in{padding:2px 16px 16px;border-top:1px solid var(--line)}.in p{margin:12px 0}
.lv{font-size:13px;font-weight:700;min-width:62px}.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low,.informational{color:var(--low)}
code{display:block;font:13px/1.5 Consolas,monospace;white-space:pre-wrap;word-break:break-word;background:var(--bg);padding:8px 10px;border-radius:6px;margin:6px 0;color:var(--ink)}
a{color:inherit}
"""


def evidence(alert: Alert, count: int = 3) -> list[str]:
    lines = []
    for e in alert.events:
        text = " | ".join(f"{n}: {str(e.get(n)).strip()[:300]}" for n in SHOWN if e.get(n) not in (None, "", "-"))
        if text and text not in lines:
            lines.append(text)
        if len(lines) == count:
            break
    return lines


def _attack(technique: str) -> str:
    return f'<a href="https://attack.mitre.org/techniques/{technique.replace(".", "/")}/">{technique}</a>'


def _results(title: str, note: str, results: list[Result]) -> str:
    rows = ""
    for r in results:
        rules = ", ".join(sorted({escape(str(a.rule.title)) for a in r.alerts})) or "None"
        if not r.expected:
            state = ("ok", "Quiet") if not r.alerts else ("no", "False alarm")
        else:
            state = ("ok", "Detected") if r.detected else ("no", "Missed")
        rows += (f'<tr><td>{escape(r.title)}</td><td><span class="st {state[0]}">{state[1]}</span></td><td>{rules}</td></tr>')
    return (f"<h2>{title}</h2><p>{note}</p><br><div class=box><table><tr><th>What happened</th><th>Result</th><th>Rules that reacted</th></tr>"
            f"{rows}</table></div>")


def build(alerts: list[Alert], events: int, results: list[Result] = (), system: str = "", note: str = "") -> str:
    attacks = [r for r in results if r.expected]
    seen = sum(r.detected for r in attacks)
    techniques = {t for a in alerts for t in a.techniques}
    tiles = [(f"{events:,}", "events read"), (len(alerts), "alerts")]
    if attacks:
        tiles.insert(0, (f"{seen} of {len(attacks)}", "attacks detected"))
    tiles.append((len(techniques), "ATT&amp;CK techniques seen"))
    out = [f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
           f"<title>Detection report</title><style>{CSS}</style><main><h1>Detection report</h1>"
           f"<p>{escape(system)}{' · ' if system else ''}{datetime.now(UTC):%d %B %Y, %H:%M} UTC</p><div class=sum>"
           + "".join(f"<div><b>{v}</b><span>{t}</span></div>" for v, t in tiles) + "</div>"]
    if results:
        out.append(_results("Attacks played", note, list(results)))
    out.append("<h2>Alerts</h2>")
    for a in sorted(alerts, key=lambda a: (-LEVELS.index(a.level), a.raised)):
        proof = "".join(f"<code>{escape(x)}</code>" for x in evidence(a))
        response = a.rule.custom_attributes.get("response", "")
        out.append(f"<details><summary><span class='lv {a.level}'>{a.level.capitalize()}</span><b>{escape(str(a.rule.title))}</b>"
                   f"<time>{a.raised:%H:%M:%S} UTC</time><span class=meta>{len(a.events)} event{'s' * (len(a.events) > 1)}</span></summary><div class=in>"
                   f"<p>{escape(a.rule.description or '')}</p>{proof}<p><b>What to do.</b> {escape(str(response))}</p>"
                   f"<p class=meta>Computer {escape(a.host)} · {' '.join(_attack(t) for t in a.techniques)}</p></div></details>")
    if not alerts:
        out.append("<p>No rule reacted.</p>")
    return "".join(out) + "</main></html>"


def save(path: str | Path, *args, **kwargs) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build(*args, **kwargs), encoding="utf-8")
    return path
