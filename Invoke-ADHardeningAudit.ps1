<#
.SYNOPSIS
    Read-only Active Directory hardening audit.

.DESCRIPTION
    Invoke-ADHardeningAudit audits an Active Directory domain for common
    identity-hardening weaknesses and exports the findings to CSV, JSON
    and/or a standalone HTML report.

    The script is strictly READ-ONLY: it only queries the directory with
    Get-AD* cmdlets and never creates, modifies or deletes any object,
    group membership, ACL or policy. It is safe to run in production,
    although running it first in a lab or test domain is always recommended.

    Checks performed:
      ADH-001  Privileged group membership (Domain/Enterprise/Schema Admins, ...)
      ADH-002  Kerberoastable service accounts (user accounts with SPNs)
      ADH-003  AS-REP roastable accounts (Kerberos pre-authentication disabled)
      ADH-004  Unconstrained delegation (excluding domain controllers)
      ADH-005  Constrained delegation with protocol transition
      ADH-006  Stale enabled accounts (no logon within the threshold)
      ADH-007  Accounts with "password never expires"
      ADH-008  Domain password policy weaknesses
      ADH-009  adminCount orphans (adminCount=1 but no longer privileged)
      ADH-010  Privileged accounts that are stale or never logged on

.PARAMETER Domain
    DNS name of the domain to audit. Defaults to the current domain.

.PARAMETER Server
    Domain controller to query. Defaults to the PDC emulator discovered
    for the domain, which gives the most consistent replication view.

.PARAMETER OutputPath
    Folder the reports are written to. Created if it does not exist.
    Defaults to .\ADHardeningAudit-Reports

.PARAMETER Format
    One or more of: CSV, JSON, HTML, All. Defaults to All.

.PARAMETER StaleDays
    Days without a logon after which an enabled account is considered
    stale. Defaults to 90.

.PARAMETER IncludeDisabled
    Also evaluate disabled accounts for the stale-account check.
    By default only enabled accounts are reported as stale.

.EXAMPLE
    .\Invoke-ADHardeningAudit.ps1

    Audits the current domain and writes CSV, JSON and HTML reports.

.EXAMPLE
    .\Invoke-ADHardeningAudit.ps1 -Domain corp.example.com -Format JSON,HTML -StaleDays 60

    Audits a specific domain with a 60-day staleness threshold.

.NOTES
    Author : OxHos1
    License: MIT
    Requires: Windows PowerShell 5.1+ or PowerShell 7+, RSAT ActiveDirectory
              module, and read access to the domain (a standard domain user
              can read most of the attributes used here).
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Domain,

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [string]$OutputPath = (Join-Path $PWD 'ADHardeningAudit-Reports'),

    [Parameter()]
    [ValidateSet('CSV', 'JSON', 'HTML', 'All')]
    [string[]]$Format = @('All'),

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90,

    [Parameter()]
    [switch]$IncludeDisabled
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Finding model
# ---------------------------------------------------------------------------
# Every check appends finding objects with a consistent schema so the CSV,
# JSON, HTML and the Python companion all consume exactly the same data.
$script:Findings = [System.Collections.Generic.List[object]]::new()

function Add-Finding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CheckId,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)]
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [string]$Severity,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$AffectedObject,
        [string]$DistinguishedName = '',
        [Parameter(Mandatory)][string]$Details,
        [string]$Evidence = '',
        [Parameter(Mandatory)][string]$Recommendation,
        [string]$MitreTechnique = ''
    )

    $script:Findings.Add([pscustomobject]@{
        CheckId           = $CheckId
        Title             = $Title
        Severity          = $Severity
        Category          = $Category
        AffectedObject    = $AffectedObject
        DistinguishedName = $DistinguishedName
        Details           = $Details
        Evidence          = $Evidence
        Recommendation    = $Recommendation
        MitreTechnique    = $MitreTechnique
    })
}

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Host ''
    Write-Host 'ERROR: The ActiveDirectory PowerShell module was not found.' -ForegroundColor Red
    Write-Host 'Install RSAT Active Directory tools, then re-run this script:' -ForegroundColor Yellow
    Write-Host '  Windows 10/11 : Settings > Apps > Optional features > RSAT: Active Directory Domain Services and Lightweight Directory Services Tools'
    Write-Host '  Windows Server: Install-WindowsFeature RSAT-AD-PowerShell'
    Write-Host '  PowerShell 7  : the module is supported on Windows only; run from a Windows host joined to (or able to reach) the domain.'
    exit 1
}

Import-Module ActiveDirectory -ErrorAction Stop

try {
    if ($Domain) {
        $domainObj = Get-ADDomain -Identity $Domain -ErrorAction Stop
    }
    else {
        $domainObj = Get-ADDomain -ErrorAction Stop
        $Domain = $domainObj.DNSRoot
    }

    if (-not $Server) {
        # The PDC emulator gives the most up-to-date view of password and
        # lockout related attributes.
        $Server = $domainObj.PDCEmulator
    }
}
catch {
    Write-Host "ERROR: Could not contact domain '$Domain'. $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Check network connectivity, DNS, and that your account can read the domain.'
    exit 1
}

$adParams = @{ Server = $Server }
$staleThreshold = (Get-Date).AddDays(-$StaleDays)

Write-Host "AD Hardening Auditor" -ForegroundColor Cyan
Write-Host "Domain : $Domain"
Write-Host "Server : $Server"
Write-Host "Mode   : read-only (no directory changes will be made)"
Write-Host ''

# ---------------------------------------------------------------------------
# Helper: recursive privileged group membership
# ---------------------------------------------------------------------------
$privilegedGroups = @(
    'Domain Admins',
    'Enterprise Admins',
    'Schema Admins',
    'Administrators',
    'Account Operators',
    'Backup Operators',
    'Server Operators',
    'Print Operators',
    'DnsAdmins',
    'Group Policy Creator Owners'
)

# Well-known built-in accounts that are expected in privileged groups and
# should not generate noise. They are still listed in the evidence trail
# of the group summary finding.
$expectedMembers = @('Administrator', 'krbtgt')

$privilegedMembers = @{}   # SamAccountName -> list of groups

foreach ($groupName in $privilegedGroups) {
    try {
        $group = Get-ADGroup -Identity $groupName @adParams -ErrorAction Stop
    }
    catch {
        # Enterprise/Schema Admins only exist in the forest root domain.
        Write-Verbose "Group '$groupName' not present in $Domain, skipping."
        continue
    }

    $members = @(Get-ADGroupMember -Identity $group -Recursive @adParams -ErrorAction SilentlyContinue)

    foreach ($member in $members) {
        if (-not $privilegedMembers.ContainsKey($member.SamAccountName)) {
            $privilegedMembers[$member.SamAccountName] = [System.Collections.Generic.List[string]]::new()
        }
        $privilegedMembers[$member.SamAccountName].Add($groupName)
    }

    $userMembers = @($members | Where-Object { $_.objectClass -eq 'user' -and $expectedMembers -notcontains $_.SamAccountName })

    if ($userMembers.Count -gt 0) {
        $severity = switch ($groupName) {
            'Domain Admins'     { 'High' }
            'Enterprise Admins' { 'Critical' }
            'Schema Admins'     { 'Critical' }
            default             { 'Medium' }
        }

        Add-Finding -CheckId 'ADH-001' `
            -Title "Privileged group '$groupName' has $($userMembers.Count) user member(s)" `
            -Severity $severity `
            -Category 'Privileged Access' `
            -AffectedObject $groupName `
            -DistinguishedName $group.DistinguishedName `
            -Details "Every member of '$groupName' holds standing privileged access. Membership should be minimal, individually owned, and reviewed regularly; prefer just-in-time elevation (e.g. PAM / tiered administration) over permanent membership." `
            -Evidence (($userMembers | ForEach-Object { $_.SamAccountName }) -join ', ') `
            -Recommendation "Review each member of '$groupName'; remove standing access where possible, use separate admin accounts, and protect remaining members with MFA / smart-card logon and a tiered admin model." `
            -MitreTechnique 'T1078.002 Valid Accounts: Domain Accounts'
    }
}

# ---------------------------------------------------------------------------
# Load user and computer objects once, reuse across checks
# ---------------------------------------------------------------------------
$userProperties = @(
    'SamAccountName', 'Enabled', 'LastLogonDate', 'PasswordNeverExpires',
    'PasswordLastSet', 'ServicePrincipalName', 'DoesNotRequirePreAuth',
    'TrustedForDelegation', 'TrustedToAuthForDelegation',
    'msDS-AllowedToDelegateTo', 'adminCount', 'MemberOf',
    'whenCreated', 'Description'
)

$allUsers = @(Get-ADUser -Filter * -Properties $userProperties @adParams)
$enabledUsers = @($allUsers | Where-Object { $_.Enabled })

$computerProperties = @(
    'SamAccountName', 'Enabled', 'LastLogonDate',
    'TrustedForDelegation', 'TrustedToAuthForDelegation',
    'msDS-AllowedToDelegateTo', 'PrimaryGroupID', 'OperatingSystem'
)
$allComputers = @(Get-ADComputer -Filter * -Properties $computerProperties @adParams)

# PrimaryGroupID 516 = Domain Controllers, 521 = Read-only Domain Controllers.
$domainControllerNames = @(
    $allComputers |
        Where-Object { $_.PrimaryGroupID -in 516, 521 } |
        ForEach-Object { $_.SamAccountName }
)

# ---------------------------------------------------------------------------
# ADH-002 Kerberoastable service accounts
# ---------------------------------------------------------------------------
foreach ($user in $enabledUsers) {
    $spns = @($user.ServicePrincipalName)
    if ($spns.Count -eq 0) { continue }
    if ($user.SamAccountName -eq 'krbtgt') { continue }

    $isPrivileged = $privilegedMembers.ContainsKey($user.SamAccountName)
    $severity = if ($isPrivileged) { 'Critical' } else { 'High' }

    Add-Finding -CheckId 'ADH-002' `
        -Title 'Kerberoastable service account (user account with SPN)' `
        -Severity $severity `
        -Category 'Kerberos' `
        -AffectedObject $user.SamAccountName `
        -DistinguishedName $user.DistinguishedName `
        -Details 'Any authenticated user can request a Kerberos service ticket for this account and crack it offline. Weak or old service-account passwords are a common path to privilege escalation.' `
        -Evidence ("SPN(s): " + ($spns -join ', ') +
                   $(if ($isPrivileged) { " | Privileged group member: " + ($privilegedMembers[$user.SamAccountName] -join ', ') } else { '' }) +
                   $(if ($user.PasswordLastSet) { " | Password last set: $($user.PasswordLastSet.ToString('yyyy-MM-dd'))" } else { '' })) `
        -Recommendation 'Prefer group Managed Service Accounts (gMSA) with automatic rotation. Otherwise use a long (25+ character) random password, rotate it regularly, remove unnecessary SPNs, and never grant service accounts privileged group membership.' `
        -MitreTechnique 'T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting'
}

# ---------------------------------------------------------------------------
# ADH-003 AS-REP roastable accounts
# ---------------------------------------------------------------------------
foreach ($user in $enabledUsers) {
    if (-not $user.DoesNotRequirePreAuth) { continue }

    $isPrivileged = $privilegedMembers.ContainsKey($user.SamAccountName)
    $severity = if ($isPrivileged) { 'Critical' } else { 'High' }

    Add-Finding -CheckId 'ADH-003' `
        -Title 'AS-REP roastable account (Kerberos pre-authentication disabled)' `
        -Severity $severity `
        -Category 'Kerberos' `
        -AffectedObject $user.SamAccountName `
        -DistinguishedName $user.DistinguishedName `
        -Details 'With pre-authentication disabled, anyone can request an AS-REP for this account without knowing the password and crack the encrypted portion offline.' `
        -Evidence 'DoesNotRequirePreAuth = True' `
        -Recommendation 'Re-enable Kerberos pre-authentication (clear "Do not require Kerberos preauthentication") unless a legacy application absolutely requires it; if it must stay, use a long random password and monitor for AS-REQ anomalies.' `
        -MitreTechnique 'T1558.004 Steal or Forge Kerberos Tickets: AS-REP Roasting'
}

# ---------------------------------------------------------------------------
# ADH-004 / ADH-005 Delegation
# ---------------------------------------------------------------------------
foreach ($principal in @($enabledUsers) + @($allComputers | Where-Object { $_.Enabled })) {
    $isDC = $domainControllerNames -contains $principal.SamAccountName

    if ($principal.TrustedForDelegation -and -not $isDC) {
        Add-Finding -CheckId 'ADH-004' `
            -Title 'Unconstrained delegation enabled' `
            -Severity 'Critical' `
            -Category 'Delegation' `
            -AffectedObject $principal.SamAccountName `
            -DistinguishedName $principal.DistinguishedName `
            -Details 'This principal is trusted for unconstrained delegation. If it is compromised, Kerberos TGTs of users who authenticate to it (including admins) can be harvested and reused.' `
            -Evidence 'TrustedForDelegation = True (not a domain controller)' `
            -Recommendation 'Remove unconstrained delegation. Migrate to constrained delegation or resource-based constrained delegation (RBCD) scoped to specific services, and mark privileged accounts as "sensitive and cannot be delegated".' `
            -MitreTechnique 'T1550.003 Use Alternate Authentication Material: Pass the Ticket'
    }

    $delegateTo = @($principal.'msDS-AllowedToDelegateTo')
    if ($delegateTo.Count -gt 0 -and $principal.TrustedToAuthForDelegation) {
        Add-Finding -CheckId 'ADH-005' `
            -Title 'Constrained delegation with protocol transition' `
            -Severity 'High' `
            -Category 'Delegation' `
            -AffectedObject $principal.SamAccountName `
            -DistinguishedName $principal.DistinguishedName `
            -Details 'Protocol transition ("use any authentication protocol") lets this principal impersonate any user to the listed services without the user authenticating first, which is frequently abused for privilege escalation.' `
            -Evidence ("Allowed to delegate to: " + ($delegateTo -join ', ')) `
            -Recommendation 'Remove protocol transition where possible (require Kerberos authentication), scope delegation to the minimum services, and review whether the delegation is still needed at all.' `
            -MitreTechnique 'T1550.003 Use Alternate Authentication Material: Pass the Ticket'
    }
}

# ---------------------------------------------------------------------------
# ADH-006 Stale accounts
# ---------------------------------------------------------------------------
$staleCandidates = if ($IncludeDisabled) { $allUsers } else { $enabledUsers }

foreach ($user in $staleCandidates) {
    if ($expectedMembers -contains $user.SamAccountName) { continue }

    $lastLogon = $user.LastLogonDate
    $isStale = ($null -eq $lastLogon) -or ($lastLogon -lt $staleThreshold)
    if (-not $isStale) { continue }

    # A freshly created account that has simply not logged on yet is noise.
    if ($null -eq $lastLogon -and $user.whenCreated -gt $staleThreshold) { continue }

    $isPrivileged = $privilegedMembers.ContainsKey($user.SamAccountName)
    $severity = if ($isPrivileged) { 'High' } else { 'Medium' }

    Add-Finding -CheckId 'ADH-006' `
        -Title "Stale account (no logon in $StaleDays+ days)" `
        -Severity $severity `
        -Category 'Account Hygiene' `
        -AffectedObject $user.SamAccountName `
        -DistinguishedName $user.DistinguishedName `
        -Details 'Dormant enabled accounts are attractive targets: they are rarely monitored, often have old passwords, and their compromise may go unnoticed for a long time.' `
        -Evidence ("Enabled: $($user.Enabled) | Last logon: " +
                   $(if ($lastLogon) { $lastLogon.ToString('yyyy-MM-dd') } else { 'never' }) +
                   " | Created: $($user.whenCreated.ToString('yyyy-MM-dd'))") `
        -Recommendation 'Confirm with the account owner/manager. Disable accounts that are no longer needed, then delete them after a grace period. Automate this with a recurring stale-account review.' `
        -MitreTechnique 'T1078.002 Valid Accounts: Domain Accounts'
}

# ---------------------------------------------------------------------------
# ADH-007 Password never expires
# ---------------------------------------------------------------------------
foreach ($user in $enabledUsers) {
    if (-not $user.PasswordNeverExpires) { continue }
    if ($user.SamAccountName -eq 'krbtgt') { continue }

    $isPrivileged = $privilegedMembers.ContainsKey($user.SamAccountName)
    $severity = if ($isPrivileged) { 'High' } else { 'Medium' }

    Add-Finding -CheckId 'ADH-007' `
        -Title 'Account password is set to never expire' `
        -Severity $severity `
        -Category 'Password Policy' `
        -AffectedObject $user.SamAccountName `
        -DistinguishedName $user.DistinguishedName `
        -Details 'A password that never expires can be cracked or leaked once and reused indefinitely, and these accounts are frequently shared or forgotten.' `
        -Evidence ("PasswordNeverExpires = True | Password last set: " +
                   $(if ($user.PasswordLastSet) { $user.PasswordLastSet.ToString('yyyy-MM-dd') } else { 'unknown' })) `
        -Recommendation 'Remove the "password never expires" flag for human accounts. For service accounts, migrate to gMSA; if that is impossible, use a long random password and rotate it on a schedule.' `
        -MitreTechnique 'T1078.002 Valid Accounts: Domain Accounts'
}

# ---------------------------------------------------------------------------
# ADH-008 Domain password policy
# ---------------------------------------------------------------------------
try {
    $policy = Get-ADDefaultDomainPasswordPolicy @adParams

    if ($policy.MinPasswordLength -lt 12) {
        Add-Finding -CheckId 'ADH-008' `
            -Title "Minimum password length is $($policy.MinPasswordLength) (below 12)" `
            -Severity 'Medium' `
            -Category 'Password Policy' `
            -AffectedObject $Domain `
            -Details 'Short minimum lengths make password spraying and offline cracking materially easier. Current guidance (Microsoft / NIST SP 800-63B) favours longer passphrases over complexity rules.' `
            -Evidence "MinPasswordLength = $($policy.MinPasswordLength)" `
            -Recommendation 'Raise the minimum password length to at least 12-14 characters, enable banned-password protection (e.g. Entra Password Protection), and enforce MFA.' `
            -MitreTechnique 'T1110 Brute Force'
    }

    if (-not $policy.ComplexityEnabled) {
        Add-Finding -CheckId 'ADH-008' `
            -Title 'Password complexity is disabled in the domain policy' `
            -Severity 'Medium' `
            -Category 'Password Policy' `
            -AffectedObject $Domain `
            -Details 'Without complexity or banned-password controls, users tend to choose predictable passwords that appear in spraying wordlists.' `
            -Evidence 'ComplexityEnabled = False' `
            -Recommendation 'Enable complexity requirements or, preferably, deploy banned-password protection and a longer minimum length.' `
            -MitreTechnique 'T1110.003 Brute Force: Password Spraying'
    }

    if ($policy.LockoutThreshold -eq 0) {
        Add-Finding -CheckId 'ADH-008' `
            -Title 'Account lockout threshold is 0 (lockout disabled)' `
            -Severity 'High' `
            -Category 'Password Policy' `
            -AffectedObject $Domain `
            -Details 'With no lockout threshold, online password guessing and spraying against domain accounts is unlimited.' `
            -Evidence 'LockoutThreshold = 0' `
            -Recommendation 'Set a lockout threshold (e.g. 10 attempts) with a sensible observation window and duration, and alert on lockout spikes.' `
            -MitreTechnique 'T1110 Brute Force'
    }

    if ($policy.PasswordHistoryCount -lt 10) {
        Add-Finding -CheckId 'ADH-008' `
            -Title "Password history count is $($policy.PasswordHistoryCount) (below 10)" `
            -Severity 'Low' `
            -Category 'Password Policy' `
            -AffectedObject $Domain `
            -Details 'A short password history lets users cycle back to a small set of familiar passwords, weakening rotation.' `
            -Evidence "PasswordHistoryCount = $($policy.PasswordHistoryCount)" `
            -Recommendation 'Raise the password history to at least 10-24 remembered passwords.' `
            -MitreTechnique 'T1110 Brute Force'
    }
}
catch {
    Write-Warning "Could not read the domain password policy: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# ADH-009 adminCount orphans
# ---------------------------------------------------------------------------
foreach ($user in $allUsers) {
    if ($user.adminCount -ne 1) { continue }
    if ($expectedMembers -contains $user.SamAccountName) { continue }
    if ($privilegedMembers.ContainsKey($user.SamAccountName)) { continue }

    Add-Finding -CheckId 'ADH-009' `
        -Title 'adminCount orphan (adminCount=1 but not in any privileged group)' `
        -Severity 'Medium' `
        -Category 'Privileged Access' `
        -AffectedObject $user.SamAccountName `
        -DistinguishedName $user.DistinguishedName `
        -Details 'adminCount is set when an account joins a protected group and is not cleared automatically when it leaves. Orphans keep AdminSDHolder-protected ACLs, which breaks normal permission inheritance and can hide the account from routine administration and auditing.' `
        -Evidence 'adminCount = 1, no current privileged group membership found' `
        -Recommendation 'After confirming the account is no longer privileged, clear adminCount and re-enable ACL inheritance on the object, then verify permissions.' `
        -MitreTechnique 'T1098 Account Manipulation'
}

# ---------------------------------------------------------------------------
# ADH-010 Stale privileged accounts
# ---------------------------------------------------------------------------
foreach ($user in $enabledUsers) {
    if (-not $privilegedMembers.ContainsKey($user.SamAccountName)) { continue }
    if ($expectedMembers -contains $user.SamAccountName) { continue }

    $lastLogon = $user.LastLogonDate
    if ($null -ne $lastLogon -and $lastLogon -ge $staleThreshold) { continue }

    Add-Finding -CheckId 'ADH-010' `
        -Title 'Privileged account is stale or has never logged on' `
        -Severity 'High' `
        -Category 'Privileged Access' `
        -AffectedObject $user.SamAccountName `
        -DistinguishedName $user.DistinguishedName `
        -Details 'Standing privileged access on an account nobody uses is pure risk: if its password is guessed, cracked or leaked, the attacker inherits the privilege with little chance of detection.' `
        -Evidence ("Privileged groups: " + ($privilegedMembers[$user.SamAccountName] -join ', ') +
                   " | Last logon: " + $(if ($lastLogon) { $lastLogon.ToString('yyyy-MM-dd') } else { 'never' })) `
        -Recommendation 'Remove the privileged group membership or disable the account. Re-grant access just-in-time when it is actually needed.' `
        -MitreTechnique 'T1078.002 Valid Accounts: Domain Accounts'
}

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
$severityOrder = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$sortedFindings = @($script:Findings | Sort-Object { $severityOrder[$_.Severity] }, CheckId, AffectedObject)

$summary = [ordered]@{}
foreach ($sev in 'Critical', 'High', 'Medium', 'Low', 'Info') {
    $summary[$sev] = @($sortedFindings | Where-Object { $_.Severity -eq $sev }).Count
}

Write-Host ''
Write-Host "Audit complete for $Domain" -ForegroundColor Cyan
Write-Host ("Findings: {0}  (Critical {1} | High {2} | Medium {3} | Low {4} | Info {5})" -f `
    $sortedFindings.Count, $summary.Critical, $summary.High, $summary.Medium, $summary.Low, $summary.Info)

if (-not (Test-Path -LiteralPath $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$baseName = "ADHardeningAudit-$($Domain -replace '[^A-Za-z0-9.-]', '_')-$timestamp"
$wantCsv  = ($Format -contains 'All') -or ($Format -contains 'CSV')
$wantJson = ($Format -contains 'All') -or ($Format -contains 'JSON')
$wantHtml = ($Format -contains 'All') -or ($Format -contains 'HTML')

if ($wantCsv) {
    $csvPath = Join-Path $OutputPath "$baseName.csv"
    $sortedFindings | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV  report: $csvPath"
}

if ($wantJson) {
    $jsonPath = Join-Path $OutputPath "$baseName.json"
    $report = [ordered]@{
        tool        = 'AD Hardening Auditor'
        version     = '1.0.0'
        domain      = $Domain
        server      = $Server
        generatedAt = (Get-Date).ToString('o')
        staleDays   = $StaleDays
        summary     = $summary
        findings    = $sortedFindings
    }
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    Write-Host "JSON report: $jsonPath"
}

if ($wantHtml) {
    $htmlPath = Join-Path $OutputPath "$baseName.html"

    $rows = foreach ($f in $sortedFindings) {
        $sevClass = $f.Severity.ToLowerInvariant()
        "<tr><td><span class='sev $sevClass'>$($f.Severity)</span></td>" +
        "<td>$([System.Net.WebUtility]::HtmlEncode($f.CheckId))</td>" +
        "<td><strong>$([System.Net.WebUtility]::HtmlEncode($f.Title))</strong><br>" +
        "<span class='muted'>$([System.Net.WebUtility]::HtmlEncode($f.Details))</span></td>" +
        "<td>$([System.Net.WebUtility]::HtmlEncode($f.AffectedObject))</td>" +
        "<td class='muted'>$([System.Net.WebUtility]::HtmlEncode($f.Evidence))</td>" +
        "<td>$([System.Net.WebUtility]::HtmlEncode($f.Recommendation))</td>" +
        "<td class='muted'>$([System.Net.WebUtility]::HtmlEncode($f.MitreTechnique))</td></tr>"
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AD Hardening Audit - $Domain</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; margin: 2rem; color: #1a1a1a; }
  h1 { color: #123a5f; margin-bottom: .2rem; }
  .muted { color: #555; font-size: .88em; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
  th, td { border: 1px solid #d5dbe1; padding: .5rem .6rem; text-align: left; vertical-align: top; font-size: .92em; }
  th { background: #123a5f; color: #fff; }
  tr:nth-child(even) { background: #f4f7fa; }
  .sev { padding: .12rem .5rem; border-radius: .7rem; color: #fff; font-weight: 600; font-size: .85em; white-space: nowrap; }
  .critical { background: #8b0000; } .high { background: #c0392b; }
  .medium { background: #d4820a; } .low { background: #7f8c8d; } .info { background: #2e6da4; }
  .cards { display: flex; gap: .8rem; flex-wrap: wrap; margin-top: 1rem; }
  .card { border: 1px solid #d5dbe1; border-radius: .5rem; padding: .7rem 1.1rem; min-width: 7rem; text-align: center; }
  .card .n { font-size: 1.6rem; font-weight: 700; }
</style>
</head>
<body>
<h1>AD Hardening Audit</h1>
<p class="muted">Domain: <strong>$Domain</strong> &middot; Server: $Server &middot; Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; Read-only audit, no changes were made.</p>
<div class="cards">
  <div class="card"><div class="n">$($summary.Critical)</div>Critical</div>
  <div class="card"><div class="n">$($summary.High)</div>High</div>
  <div class="card"><div class="n">$($summary.Medium)</div>Medium</div>
  <div class="card"><div class="n">$($summary.Low)</div>Low</div>
  <div class="card"><div class="n">$($sortedFindings.Count)</div>Total</div>
</div>
<table>
<tr><th>Severity</th><th>Check</th><th>Finding</th><th>Affected object</th><th>Evidence</th><th>Recommendation</th><th>MITRE ATT&amp;CK</th></tr>
$($rows -join "`n")
</table>
<p class="muted">Generated by AD Hardening Auditor by OxHos1. Findings should be validated in context before remediation; some configurations may be intentional and compensated by other controls.</p>
</body>
</html>
"@
    $html | Set-Content -LiteralPath $htmlPath -Encoding UTF8
    Write-Host "HTML report: $htmlPath"
}

# Return findings to the pipeline as well, for automation / CI use.
$sortedFindings
