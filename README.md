<div align="center">

# 🔎 Detection-Lab

**Play real attack techniques on Windows, and prove that each one is detected.**

[![tests](https://github.com/Yassinewex/Detection-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/Detection-Lab/actions/workflows/tests.yml)
![Sigma](https://img.shields.io/badge/Sigma-45%20rule%20files-1F6FEB)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v20-C0392B)
![Windows Server](https://img.shields.io/badge/Windows%20Server-2022%20%7C%202025-0078D4)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)

<img src="docs/images/chain.svg" alt="A phishing email gives a list of sites to Cloud-SOC and rules to Detection-Lab. Cloud-SOC reads the logs of Azure and of the Windows servers. Every project sends its alerts to the SOC" width="900">

[Try it](#-try-it) · [Screenshots](#-screenshots) · [Results](#-results) · [Build the lab](#-build-the-lab) · [All the rules](docs/DETECTIONS.md) · [With my other projects](#-with-my-other-projects)

</div>

---

## 📌 Overview
A detection rule that nobody has tested is only a hope. This project tests every rule against an attack:

| Step | What happens |
|---|---|
| **1. Attack** | A script leaves the same traces as a known attack, without the damage |
| **2. Record** | Windows and Sysmon write what they saw |
| **3. Detect** | The Sigma rules read these events |
| **4. Prove** | A report shows each attack: detected or missed, by which rule, with the proof |

Each rule also says what else could cause the alert, and what to do next. They are all explained on [one page](docs/DETECTIONS.md).

---

## 🚀 Try it

You need Python 3.11 or newer. No Windows server and no virtual machine: the repository contains events recorded on a real Windows Server.

```
git clone https://github.com/Yassinewex/Detection-Lab
cd Detection-Lab
pip install -r requirements.txt
python -m detectionlab demo --report report.html
```

Then open `report.html`.

| Command | What it does |
|---|---|
| `python -m detectionlab demo` | Runs the rules on the recorded events |
| `python -m detectionlab detect events.json` | Runs the rules on **your** events |
| `python -m detectionlab recorded` | Runs the rules on 82 attacks recorded by other people (downloads about 46 MB) |
| `python -m detectionlab convert --to splunk` | Translates the rules for Splunk (or `elastic`) |
| `python -m detectionlab check` | Checks that every rule is valid and tested |

> ⚠️ `recorded` downloads events that contain real attack commands. They are only text, but your antivirus may block them. The [GitHub tests](https://github.com/Yassinewex/Detection-Lab/actions/workflows/tests.yml) already run this command for you.

---

## 📸 Screenshots

**Every attack, and the rule that saw it**

<img src="docs/images/report.png" alt="Report: list of the attacks played, each marked detected, with the names of the rules" width="860">

**One alert: the proof, and what to do**

<img src="docs/images/alert.png" alt="An open alert with the command that was run, the ATT&CK technique and the action to take" width="860">

---

## 📊 Results

| Test | Result |
|---|---|
| 🎯 Attacks played on Windows Server 2022 and 2025, at each change | **21 of 21** on both |
| 😌 Ordinary work played on the same servers | **No alert** |
| 🌍 Attacks recorded by [other people](https://github.com/OTRF/Security-Datasets), with tools such as Mimikatz, Empire and Covenant | **81 of 82** detected |

**How good are the rules on something new?** 40 of the 82 recordings were used to write the rules. The other 42 were kept apart, and on the first try the rules detected **31 of 42**. I then used the 11 misses to correct them. So expect about three attacks in four on something never seen, not 81 of 82.

**The one that is still missed** is a single `net localgroup administrators` command. An administrator types it every day: an alert on one command would be noise. The rule waits for several discovery commands in a row.

**Other limits**
- “Ordinary work” here is a short script. A real company has more programs: watch the rules for a few days and add your exceptions before you trust the alerts.
- The rules only see what Windows writes. Without Sysmon, those about the registry, DNS and memory see nothing.

---

## 🧪 Build the lab

Use a virtual machine that you can delete. Never a computer that is in service: the scripts change its audit policy and create accounts for a few seconds.

**1.** Copy this repository to the machine, and download [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon).

**2.** Open **PowerShell as administrator** in the folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass

.\lab\Enable-Telemetry.ps1 -LabMachine -SysmonPath C:\Tools\Sysmon64.exe
.\lab\Invoke-Simulation.ps1 -LabMachine
.\lab\Export-Events.ps1
```

**3.** Look at the result:

```powershell
python -m detectionlab detect events.json --run run.json --report report.html
```

The simulations are short and readable, in [`lab/simulations`](lab/simulations). Each one removes what it created. To add yours, write the script there and its line in [`lab/scenarios.yml`](lab/scenarios.yml).

---

## 🧩 With my other projects

| Project | Its part |
|---|---|
| 🚀 [**BreachGate**](https://github.com/Yassinewex/BreachGate) | Attacks a web app like a hacker before launch and gives a ship / don't-ship verdict (DAST) |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | Reads a suspicious email and writes the rules to find who clicked |
| 🔎 **Detection-Lab** | Runs these rules, and its own, on Windows events |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | Watches Azure and Microsoft 365 with Microsoft Sentinel, together with the servers of the office |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | Receives the alerts, for triage and investigation |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | Attacks a lab Active Directory and measures how many of these rules catch it |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | Finds cloud misconfigurations and fixes them before an attack (CSPM) |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | Catches insecure code and dependencies before release (DevSecOps) |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | The Windows network to protect |

**From the email to the click.** Put both projects in the same folder, then:

```
cd Phishing-Analyzer
pip install -r requirements.txt
python -m phishing check samples/bank_link.eml samples/invoice_script.eml --sigma ../rules

cd ../Detection-Lab
python -m detectionlab demo --rules ../rules
```

One more attack appears: **Phishing link clicked**. No general rule can see it, because opening a site is normal. Only the email says that this site is bad.

**To the SOC.** Create an API token in the SOC platform, put it in the `SOC_TOKEN` variable, and add `--soc http://127.0.0.1:5000` to `demo` or `detect`. Each alert arrives with its level, its technique and its proof.

---

## ✅ Tests

| Test | What is checked |
|---|---|
| Rules and code | 34 unit tests, ATT&CK numbers compared with the official list, PowerShell analysis |
| Attacks played | Windows Server 2022 and 2025: everything detected, ordinary work quiet |
| Attacks recorded by others | The build fails under 81 of 82 |
| All together | Email → rules → Windows events → alerts in a running SOC |

## 🗂️ Files

```
rules/         the Sigma rules, one folder for each ATT&CK tactic
lab/           turn on the logs · play the attacks · save the events
detectionlab/  the engine that runs the rules, and the report
samples/       events recorded on a real Windows Server, for the demo
docs/          every rule explained · file for the ATT&CK Navigator
```

[`docs/attack-navigator.json`](docs/attack-navigator.json) opens in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) and shows what is covered.

## 🎓 Skills shown
Detection engineering · Sigma · MITRE ATT&CK · Windows event logs · Sysmon · PowerShell · Python · Splunk and Elastic queries · Continuous testing
