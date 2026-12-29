"""The three projects together: phishing email -> rules -> Windows events -> alerts in the SOC.

python tests/together.py ../Phishing-Analyzer ../SOC [events.json run.json]
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
PORT = 5187
URL = f"http://127.0.0.1:{PORT}"
CREATE_USER = """
import hashlib, sys
from app import create_app, db
from app.models import User, JetonAPI
with create_app().app_context():
    user = User(username="lab", nom_complet="Lab", email="lab@soc.local", role="analyste_l2", doit_changer_mdp=False)
    user.set_password(sys.argv[1] + "Aa1!")
    db.session.add(user)
    db.session.flush()
    db.session.add(JetonAPI(nom="lab", empreinte=hashlib.sha256(sys.argv[1].encode()).hexdigest(), prefixe=sys.argv[1][:10], user_id=user.id))
    db.session.commit()
"""


def run(*command, folder: Path, env: dict | None = None) -> str:
    done = subprocess.run([sys.executable, *map(str, command)], cwd=folder, env=os.environ | {"PYTHONUTF8": "1"} | (env or {}),  # noqa: S603
                          capture_output=True, text=True, encoding="utf-8")
    print(done.stdout[-3000:])
    if done.returncode:
        sys.exit(f"{command[:4]} failed\n{done.stderr[-3000:]}")
    return done.stdout


def ask(path: str, token: str) -> dict:
    request = urllib.request.Request(URL + path, headers={"Authorization": f"Bearer {token}"})    # noqa: S310
    with urllib.request.urlopen(request, timeout=10) as answer:                                   # noqa: S310
        return json.load(answer)


def main(phishing: Path, soc: Path, *recording: str) -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        rules, token = Path(folder) / "rules", "soc_" + secrets.token_urlsafe(32)
        env = {"DATABASE_URL": f"sqlite:///{(Path(folder) / 'soc.db').as_posix()}", "SECRET_KEY": secrets.token_hex(32), "PORT": str(PORT)}
        run("-c", CREATE_USER, token, folder=soc, env=env)
        server = subprocess.Popen([sys.executable, "run.py"], cwd=soc, env=os.environ | env, stdout=subprocess.DEVNULL)           # noqa: S603
        try:
            for _ in range(40):
                try:
                    before = ask("/api/alertes", token)["total"]
                    break
                except OSError:
                    time.sleep(0.5)
            else:
                sys.exit("SOC did not start")
            emails = [phishing / "samples" / f"{n}.eml" for n in ("bank_link", "invoice_script")]
            run("-m", "phishing", "check", *emails, "--sigma", rules, "--soc", URL, folder=phishing, env={"SOC_TOKEN": token})
            source = ["detect", Path(recording[0]).resolve(), "--run", Path(recording[1]).resolve()] if recording else ["demo"]
            text = run("-m", "detectionlab", *source, "--rules", rules, "--strict", "--soc", URL, folder=HERE, env={"SOC_TOKEN": token})
            after = ask("/api/alertes?limit=500", token)
        finally:
            server.terminate()
            server.wait(10)
    created = [a["regle"] for a in after["resultats"]]
    print("Alerts in the SOC:", after["total"] - before)
    for wanted in ("phishing:", "sigma:phishing_", "sigma:document_or_script_starts_shell"):
        if not any(r.startswith(wanted) for r in created):
            sys.exit(f"No alert {wanted} in the SOC")
    if "Phishing link clicked" not in text:
        sys.exit("The click was not checked")
    print("The email, the click and the attachment are all in the SOC")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), *sys.argv[3:])
