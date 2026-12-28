# AD Hardening Auditor

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%2F%20Active%20Directory-0078D6)
![Mode](https://img.shields.io/badge/Mode-Read--only-success)
![License](https://img.shields.io/badge/License-MIT-green)

A **read-only** Active Directory hardening audit tool. It finds the identity
weaknesses attackers actually use — Kerberoastable service accounts, AS-REP
roasting, dangerous delegation, standing privileged access, stale accounts
and weak password policy — and turns them into prioritised, remediation-ready
reports (CSV / JSON / HTML), with MITRE ATT&CK mapping for every check.

> **Safety first:** the script only runs `Get-AD*` queries. It never creates,
> modifies or deletes directory objects, memberships, ACLs or policies, so it
> is safe to run against production — and you should still validate findings
> in context before remediating.

---

## Why I built this

Across 3+ years administering Active Directory, Entra ID and endpoint security
in production environments, the same handful of misconfigurations
kept appearing in every review: service accounts in Domain Admins, delegation
left over from old applications, dormant accounts nobody owned. As a
penetration tester, those are exactly the paths I
use to escalate privileges in labs. This tool closes the loop: it audits a
domain the way an attacker would enumerate it, and reports each issue the way
an administrator needs to fix it.

## Features

| Feature | Details |
|---|---|
| 10 hardening checks | Privileged groups, Kerberoasting, AS-REP roasting, unconstrained & constrained delegation, stale accounts, password-never-expires, password policy, `adminCount` orphans, stale privileged accounts |
| Read-only by design | Query-only `Get-AD*` cmdlets; no writes to the directory, ever |
| Severity-rated findings | Critical / High / Medium / Low, escalated automatically when the affected account is privileged |
| Evidence + remediation | Every finding carries the observed evidence, why it matters, and a concrete fix |
| MITRE ATT&CK mapping | Each check maps to the technique it enables (e.g. T1558.003 Kerberoasting) |
| Three report formats | CSV for ticketing, JSON for automation, standalone HTML for management |
| Python companion | `tools/ad_report.py` turns JSON findings into a risk-scored summary (Markdown/HTML/JSON) |
| Sample data included | Fabricated `lab.local` dataset + generated reports, so you can see the output without a domain |

## Checks catalog

| ID | Check | Default severity | MITRE ATT&CK |
|----|-------|------------------|--------------|
| ADH-001 | Privileged group membership (Domain/Enterprise/Schema Admins, Operators, DnsAdmins, …) | Medium–Critical | T1078.002 |
| ADH-002 | Kerberoastable service accounts (user accounts with SPNs) | High (Critical if privileged) | T1558.003 |
| ADH-003 | AS-REP roastable accounts (pre-authentication disabled) | High (Critical if privileged) | T1558.004 |
| ADH-004 | Unconstrained delegation (non-DC) | Critical | T1550.003 |
| ADH-005 | Constrained delegation with protocol transition | High | T1550.003 |
| ADH-006 | Stale enabled accounts (configurable threshold) | Medium (High if privileged) | T1078.002 |
| ADH-007 | Password never expires | Medium (High if privileged) | T1078.002 |
| ADH-008 | Domain password policy (length, complexity, lockout, history) | Low–High | T1110 / T1110.003 |
| ADH-009 | `adminCount` orphans | Medium | T1098 |
| ADH-010 | Stale / never-used privileged accounts | High | T1078.002 |

Full per-check rationale, attack technique and remediation steps:
[docs/CHECKS.md](docs/CHECKS.md).

## Requirements

- Windows host (workstation or server) that can reach a domain controller
- Windows PowerShell 5.1+ or PowerShell 7+
- RSAT **ActiveDirectory** module
  (`Install-WindowsFeature RSAT-AD-PowerShell` on Server, or Optional
  Features on Windows 10/11)
- A domain account with read access (a standard domain user can read most
  attributes used; run as a domain admin only if your environment restricts
  directory reads)
- Optional: Python 3.9+ for the report companion

If the module is missing, the script exits with clear installation guidance
instead of a stack trace.

## Usage

```powershell
# Audit the current domain, all report formats
.\Invoke-ADHardeningAudit.ps1

# Audit a specific domain, 60-day staleness threshold, JSON + HTML only
.\Invoke-ADHardeningAudit.ps1 -Domain corp.example.com -StaleDays 60 -Format JSON,HTML

# Choose the output folder and include disabled accounts in the stale check
.\Invoke-ADHardeningAudit.ps1 -OutputPath C:\Audits\2026-12 -IncludeDisabled

# Findings are also returned to the pipeline for automation
$findings = .\Invoke-ADHardeningAudit.ps1 -Format JSON
$findings | Where-Object Severity -eq 'Critical'
```

Reports are written as `ADHardeningAudit-<domain>-<timestamp>.{csv,json,html}`.

### Python companion

```bash
# Risk-scored Markdown summary to stdout
python3 tools/ad_report.py sample-data/sample-findings.json

# HTML summary for sharing
python3 tools/ad_report.py findings.json --format html --output summary.html

# Machine-readable summary
python3 tools/ad_report.py findings.json --format json
```

## Sample output

The bundled sample data is a **fabricated lab domain (`lab.local`)** — no real
organisation or account is represented. It contains 14 findings across all 10
checks. The Python companion scores it **86/100 (Critical)**:

| Severity | Count |
|----------|-------|
| Critical | 3 |
| High | 5 |
| Medium | 5 |
| Low | 1 |

Top findings from the sample:

| Severity | Check | Finding | Affected object |
|----------|-------|---------|-----------------|
| Critical | ADH-004 | Unconstrained delegation enabled | `APP01$` |
| Critical | ADH-002 | Kerberoastable service account, in Domain Admins | `svc-sql` |
| Critical | ADH-001 | Enterprise Admins has 2 user members | `Enterprise Admins` |
| High | ADH-003 | AS-REP roastable account | `legacy.app` |
| High | ADH-010 | Privileged account stale since 2025 | `old.contractor` |

See the generated artefacts:
[sample summary (Markdown)](sample-data/sample-summary.md) ·
[sample report (HTML)](sample-data/sample-report.html) ·
[sample findings (JSON)](sample-data/sample-findings.json)

> 📸 _Screenshot placeholder: run the tool against a lab domain and drop the
> HTML report screenshot here as `docs/report-screenshot.png`._

## Remediation guidance (summary)

1. **Remove standing privilege.** Empty Enterprise/Schema Admins for daily
   work, shrink Domain Admins, use separate admin accounts + tiered
   administration / just-in-time elevation.
2. **Fix service accounts.** Migrate to gMSA; long random passwords; never
   privileged; remove unused SPNs.
3. **Kill dangerous delegation.** No unconstrained delegation outside DCs;
   scope constrained delegation, drop protocol transition.
4. **Enforce Kerberos hygiene.** Pre-authentication on for every account.
5. **Own the account lifecycle.** Disable/delete stale accounts, clear
   `adminCount` orphans, remove "password never expires" from human accounts.
6. **Strengthen password policy.** 12–14+ character minimum, banned-password
   protection, lockout threshold, MFA everywhere — especially privileged
   accounts.

## Project structure

```
ad-hardening-auditor/
├── Invoke-ADHardeningAudit.ps1   # Main read-only audit script
├── tools/
│   └── ad_report.py              # JSON -> risk-scored summary (md/html/json)
├── sample-data/
│   ├── sample-findings.json      # Fabricated lab.local findings
│   ├── sample-summary.md         # Generated by ad_report.py
│   └── sample-report.html        # Generated by ad_report.py
├── docs/
│   └── CHECKS.md                 # Per-check rationale & remediation
├── tests/
│   └── test_ad_report.py         # Unit tests for the Python companion
├── LICENSE
└── README.md
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- [ ] Fine-grained password policies (PSOs) and privileged-account password age
- [ ] ACL-based checks (DCSync rights, GenericAll on privileged objects)
- [ ] AD CS checks (ESC1–ESC8 style template misconfigurations)
- [ ] Trust relationship and SID-history review
- [ ] Baseline/diff mode to track remediation progress between runs
- [ ] Pester tests with mocked AD cmdlets
