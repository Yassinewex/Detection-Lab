"""Send alerts to the SOC platform (https://github.com/Yassinewex/SOC)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from .engine import Alert
from .report import evidence

SEVERITY = {"informational": "faible", "low": "faible", "medium": "moyenne", "high": "elevee", "critical": "critique"}


def to_soc(alert: Alert) -> dict:
    def first(*names):
        values = (str(e.get(n)) for e in alert.events for n in names if e.get(n) not in (None, "", "-"))
        return next(values, None)

    address = first("IpAddress")
    text = f"{alert.rule.title}. {alert.rule.description}"
    proof = evidence(alert, 1)
    return {k: v for k, v in {
        "description": (f"{text}\n{proof[0]}" if proof else text)[:3900],
        "gravite": SEVERITY[alert.level],
        "horodatage": alert.raised.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "regle": f"sigma:{alert.rule.name}"[:40],
        "mitre": next(iter(alert.techniques), None),
        "ip": address if address not in ("127.0.0.1", "::1") else None,
        "utilisateur": (first("TargetUserName", "User", "SubjectUserName") or "")[:80] or None,
        "equipement": alert.host.split(".")[0] or None,
    }.items() if v}


def send(alerts: list[Alert], url: str, token: str) -> int:
    """Send each alert. Returns how many were accepted."""
    if not url.startswith(("http://", "https://")):
        raise ValueError("The address must start with http:// or https://")
    for n, alert in enumerate(alerts):
        request = urllib.request.Request(                                       # noqa: S310 (checked above)
            url.rstrip("/") + "/api/alertes", json.dumps(to_soc(alert)).encode(),
            {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        try:
            urllib.request.urlopen(request, timeout=20).close()                 # noqa: S310
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"SOC refused alert {n + 1} ({error.code}): {error.read().decode(errors='replace')[:300]}") from None
        except urllib.error.URLError as error:
            raise RuntimeError(f"SOC does not answer at {url}: {error.reason}") from None
    return len(alerts)
