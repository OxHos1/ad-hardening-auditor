# Checks Catalog

Each check lists **what** is audited, **why it matters**, the **attack
technique** it enables, and **how to remediate** it. Severity is escalated
automatically when the affected account holds privileged group membership.

---

## ADH-001 — Privileged group membership

- **What:** Recursive membership of Domain Admins, Enterprise Admins, Schema
  Admins, Administrators, Account/Backup/Server/Print Operators, DnsAdmins and
  Group Policy Creator Owners. Built-in `Administrator`/`krbtgt` are excluded
  from the member count.
- **Why it matters:** Standing privilege is the shortest path from a single
  phished or cracked password to full domain compromise. Enterprise and
  Schema Admins extend that blast radius to the whole forest.
- **Attack technique:** T1078.002 Valid Accounts: Domain Accounts.
- **Remediation:** Keep membership minimal and individually owned. Remove
  service accounts entirely. Use separate admin accounts, tiered
  administration, just-in-time elevation (PAM), and MFA/smart-card logon for
  the members that remain. Review membership on a schedule and alert on
  changes.

## ADH-002 — Kerberoastable service accounts

- **What:** Enabled user accounts with one or more Service Principal Names
  (SPNs), including the password age and privileged membership.
- **Why it matters:** Any authenticated domain user can request a Kerberos
  service ticket (TGS) for the account; part of it is encrypted with a key
  derived from the account password and can be cracked offline with no
  further interaction with the domain.
- **Attack technique:** T1558.003 Kerberoasting.
- **Remediation:** Prefer group Managed Service Accounts (gMSA) — long,
  automatically rotated passwords managed by AD. Otherwise set a 25+
  character random password and rotate it, remove SPNs that are no longer
  needed, and never place service accounts in privileged groups. Monitor for
  bulk TGS requests (event 4769 with RC4 encryption).

## ADH-003 — AS-REP roastable accounts

- **What:** Enabled accounts with Kerberos pre-authentication disabled
  (`DoesNotRequirePreAuth`).
- **Why it matters:** Without pre-authentication, anyone — even unauthenticated
  — can request an AS-REP whose encrypted portion can be cracked offline to
  recover the account password.
- **Attack technique:** T1558.004 AS-REP Roasting.
- **Remediation:** Re-enable pre-authentication. It is almost never required by
  modern applications; if a legacy system truly needs it, isolate the account,
  give it a long random password, and alert on AS-REQ traffic for it.

## ADH-004 — Unconstrained delegation

- **What:** User/computer principals with `TrustedForDelegation` set,
  excluding domain controllers (where it is expected).
- **Why it matters:** A host trusted for unconstrained delegation receives and
  caches the TGT of every user who authenticates to it. Compromise that host
  and you can impersonate those users — including domain admins — anywhere.
- **Attack technique:** T1550.003 Pass the Ticket (TGT harvesting).
- **Remediation:** Remove unconstrained delegation everywhere except DCs.
  Migrate to constrained delegation or resource-based constrained delegation
  (RBCD) scoped to specific services. Mark privileged accounts "sensitive and
  cannot be delegated" and add them to the Protected Users group.

## ADH-005 — Constrained delegation with protocol transition

- **What:** Principals with `msDS-AllowedToDelegateTo` populated **and**
  `TrustedToAuthForDelegation` set ("use any authentication protocol").
- **Why it matters:** Protocol transition lets the principal obtain service
  tickets **as any user** without that user ever authenticating, turning a
  single service compromise into impersonation of arbitrary users (including
  admins) against the delegated services.
- **Attack technique:** T1550.003 Pass the Ticket / S4U2Self abuse.
- **Remediation:** Require Kerberos authentication (clear protocol transition)
  wherever the application supports it, scope delegation to the minimum set
  of services, and re-validate that the delegation is still required.

## ADH-006 — Stale accounts

- **What:** Enabled accounts whose last logon is older than the threshold
  (default 90 days, `-StaleDays`), or that have never logged on and were
  created before the threshold. `-IncludeDisabled` also evaluates disabled
  accounts.
- **Why it matters:** Dormant accounts are rarely monitored, often have old
  passwords, and may belong to people who have left. Their compromise is
  unlikely to be noticed quickly.
- **Attack technique:** T1078.002 Valid Accounts: Domain Accounts.
- **Remediation:** Confirm ownership with managers, disable unneeded accounts,
  delete after a grace period, and automate the review (scheduled report +
  owner attestation). Note: `LastLogonDate` is replicated with up to ~14 days
  of lag by default, so treat borderline results accordingly.

## ADH-007 — Password never expires

- **What:** Enabled accounts with `PasswordNeverExpires` set (excluding
  `krbtgt`, whose rotation is handled separately).
- **Why it matters:** A non-expiring password that is cracked, leaked or
  shared remains valid forever. These flags accumulate on service and shared
  accounts that nobody owns.
- **Attack technique:** T1078.002 Valid Accounts: Domain Accounts.
- **Remediation:** Remove the flag from human accounts. Migrate service
  accounts to gMSA; where impossible, use long random passwords with a
  documented rotation schedule. Rotate the `krbtgt` password twice on a
  regular cadence using a supported procedure.

## ADH-008 — Domain password policy weaknesses

- **What:** Default domain password policy: minimum length < 12, complexity
  disabled, lockout threshold = 0, password history < 10.
- **Why it matters:** Weak policy makes password spraying and offline cracking
  cheap, and a disabled lockout threshold removes the only native brake on
  online guessing.
- **Attack technique:** T1110 Brute Force, T1110.003 Password Spraying.
- **Remediation:** Minimum length 12–14+ (passphrases), banned-password
  protection (e.g. Microsoft Entra Password Protection), lockout threshold
  around 10 with alerting on lockout spikes, password history 10–24, and MFA
  — prioritising privileged and remote-access accounts. Consider fine-grained
  password policies for admins and service accounts.

## ADH-009 — adminCount orphans

- **What:** Accounts with `adminCount = 1` that are not currently members of
  any audited privileged group.
- **Why it matters:** `adminCount` is set by AdminSDHolder when an account
  joins a protected group and is never cleared automatically. Orphans keep
  protected ACLs: permission inheritance stays broken, routine delegation and
  auditing silently miss the account, and its history of privilege is hidden.
- **Attack technique:** T1098 Account Manipulation (persistence / evasion
  context).
- **Remediation:** Confirm the account is no longer privileged, clear
  `adminCount`, re-enable ACL inheritance on the object, and verify the
  resulting permissions. Investigate *why* the account was privileged before.

## ADH-010 — Stale privileged accounts

- **What:** Enabled privileged-group members whose last logon is older than
  the threshold (or who have never logged on).
- **Why it matters:** This is the intersection of ADH-001 and ADH-006 and the
  highest-value dormant target in most domains: full privilege, no owner
  watching, old password.
- **Attack technique:** T1078.002 Valid Accounts: Domain Accounts.
- **Remediation:** Remove the privileged membership or disable the account
  immediately; re-grant just-in-time when genuinely needed. Alert on any
  logon by a previously dormant privileged account.
