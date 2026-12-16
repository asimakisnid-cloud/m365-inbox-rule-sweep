<#PSScriptInfo

.VERSION 1.0.2

.GUID 7d2f4a91-6b3e-4c58-8e17-2a9c5f0b3d64

.AUTHOR asimakisnid-cloud

.COMPANYNAME

.COPYRIGHT (c) 2026 asimakisnid-cloud. MIT licence.

.TAGS ExchangeOnline Exchange M365 Microsoft365 Security DirectSend SMTPAUTH Forwarding MailboxPermissions Audit MSP

.LICENSEURI https://github.com/asimakisnid-cloud/m365-inbox-rule-sweep/blob/main/LICENSE

.PROJECTURI https://github.com/asimakisnid-cloud/m365-inbox-rule-sweep

.ICONURI

.EXTERNALMODULEDEPENDENCIES ExchangeOnlineManagement

.REQUIREDSCRIPTS

.EXTERNALSCRIPTDEPENDENCIES

.RELEASENOTES
1.0.2: Add a MailboxType column (UserMailbox, SharedMailbox and so on), break the REVIEW count down by check in the summary, and write an OK line when no mailbox forwards mail.
1.0.1: Look up Full Access by ExternalDirectoryObjectId and warn about mailboxes that could not be read, instead of skipping them silently.
1.0.0: First release. Read-only check of Direct Send, SMTP AUTH, mailbox auditing, external auto-forwarding, mailbox forwarding and mailbox delegations, with CSV output.

.PRIVATEDATA

#>

<#
.SYNOPSIS
    Read-only sweep of the Exchange Online settings that most often leave a tenant's mail exposed.

.DESCRIPTION
    Checks, in this order:
      1. Direct Send          Is RejectDirectSend on? If not, any server on the internet can hand mail
                              "from" your own domain straight to your users without signing in.
      2. SMTP AUTH            Is it on for the whole organisation, and which mailboxes have it switched on
                              one by one?
      3. Mailbox auditing     Has auditing been turned off for the organisation?
      4. Auto-forwarding      What do the outbound spam policies say about automatic external forwarding?
      5. Mailbox forwarding   Which mailboxes forward everything somewhere else (ForwardingSmtpAddress /
                              ForwardingAddress), and is the target outside your accepted domains?
      6. Delegations          Who holds Full Access or Send As on someone else's mailbox?

    Each finding is rated HIGH, REVIEW or OK. Checks that pass are written to the CSV as OK, so the file
    shows the whole picture and can be compared month to month.

    The script only reads. It never changes a setting, a mailbox or a permission.

    Permissions: an Exchange Online role that can read configuration, for example Global Reader or
    View-Only Organization Management. Exchange Administrator also works.

.PARAMETER OutputPath
    Folder for the CSV output. Default: .\MailExposureSweep-<date>

.PARAMETER SkipConnect
    Use an existing Connect-ExchangeOnline session.

.PARAMETER SkipDelegations
    Skip check 6. It calls Get-EXOMailboxPermission once per mailbox, so it is the slow part on large tenants.

.EXAMPLE
    .\Get-MailExposureSweep.ps1

.EXAMPLE
    Connect-ExchangeOnline -UserPrincipalName admin@contoso.onmicrosoft.com
    .\Get-MailExposureSweep.ps1 -SkipConnect -OutputPath C:\Temp\contoso-mail

.NOTES
    Run it in PowerShell 7 or a normal Windows PowerShell console, not PowerShell ISE.
    Before you set RejectDirectSend to $true, check whether a printer, scanner or line-of-business app
    sends to your users through Direct Send. Those need a connector or SMTP relay first.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) ("MailExposureSweep-{0}" -f (Get-Date -Format 'yyyy-MM-dd-HHmm'))),
    [switch]$SkipConnect,
    [switch]$SkipDelegations
)

$ErrorActionPreference = 'Stop'
$CsvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

# ---------- Connect ----------

if (-not $SkipConnect) {
    if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
        throw 'Module ExchangeOnlineManagement is missing. Install it with: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
    }
    Connect-ExchangeOnline -ShowBanner:$false
}
try {
    $org = Get-OrganizationConfig
} catch {
    throw 'Not connected to Exchange Online. Run without -SkipConnect, or run Connect-ExchangeOnline first.'
}

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
Write-Host "Organisation: $($org.Name)" -ForegroundColor Cyan

$Findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding {
    param($Severity, $Check, $Target, $Setting, $Value, $Why, $MailboxType = '')
    $Findings.Add([pscustomobject]@{
        Severity    = $Severity
        Check       = $Check
        Target      = $Target
        MailboxType = $MailboxType
        Setting     = $Setting
        Value       = $Value
        Why         = $Why
    })
}

# ---------- 1. Direct Send ----------

Write-Host 'Checking Direct Send...' -ForegroundColor Cyan
if ($org.RejectDirectSend -eq $true) {
    Add-Finding 'OK' 'Direct Send' 'Organisation' 'RejectDirectSend' 'True' 'Unauthenticated mail from your own domains is rejected.'
} else {
    Add-Finding 'HIGH' 'Direct Send' 'Organisation' 'RejectDirectSend' ([string]$org.RejectDirectSend) 'Any server can deliver mail that claims to be from your own domain to your users without signing in. Phishing campaigns use this. Check printers and apps before you turn it on.'
}

# ---------- 2. SMTP AUTH ----------

Write-Host 'Checking SMTP AUTH...' -ForegroundColor Cyan
$transport = Get-TransportConfig
if ($transport.SmtpClientAuthenticationDisabled -eq $true) {
    Add-Finding 'OK' 'SMTP AUTH' 'Organisation' 'SmtpClientAuthenticationDisabled' 'True' 'SMTP AUTH is off unless a mailbox turns it on.'
} else {
    Add-Finding 'HIGH' 'SMTP AUTH' 'Organisation' 'SmtpClientAuthenticationDisabled' ([string]$transport.SmtpClientAuthenticationDisabled) 'Every mailbox can send through SMTP AUTH. With basic auth that sign-in does not go through MFA.'
}
# $false on a mailbox means switched on for that mailbox, whatever the organisation setting says. $null means it follows the organisation.
$casOn = @(Get-CASMailbox -ResultSize Unlimited | Where-Object { $_.SmtpClientAuthenticationDisabled -eq $false })
foreach ($c in $casOn) {
    Add-Finding 'REVIEW' 'SMTP AUTH' $c.PrimarySmtpAddress 'SmtpClientAuthenticationDisabled' 'False' 'SMTP AUTH is switched on for this mailbox. Usually a printer, scanner or old app. Check it still needs it.'
}

# ---------- 3. Mailbox auditing ----------

Write-Host 'Checking mailbox auditing...' -ForegroundColor Cyan
if ($org.AuditDisabled -eq $true) {
    Add-Finding 'HIGH' 'Mailbox auditing' 'Organisation' 'AuditDisabled' 'True' 'Mailbox auditing is off. After a compromise there is no record of who read or deleted what.'
} else {
    Add-Finding 'OK' 'Mailbox auditing' 'Organisation' 'AuditDisabled' ([string]$org.AuditDisabled) 'Mailbox auditing is on for the organisation.'
}

# ---------- 4. Auto-forwarding policy ----------

Write-Host 'Checking outbound spam policies (auto-forwarding)...' -ForegroundColor Cyan
foreach ($p in @(Get-HostedOutboundSpamFilterPolicy)) {
    switch ([string]$p.AutoForwardingMode) {
        'Off'       { Add-Finding 'OK' 'Auto-forwarding' $p.Name 'AutoForwardingMode' 'Off' 'Automatic forwarding to outside addresses is blocked.' }
        'On'        { Add-Finding 'HIGH' 'Auto-forwarding' $p.Name 'AutoForwardingMode' 'On' 'Inbox rules and mailbox forwarding can send mail to any outside address. This is how a compromised mailbox leaks mail quietly.' }
        default     { Add-Finding 'REVIEW' 'Auto-forwarding' $p.Name 'AutoForwardingMode' ([string]$p.AutoForwardingMode) 'Automatic (system-controlled) behaves differently between tenants. Microsoft recommends setting On or Off explicitly.' }
    }
}

# ---------- 5. Mailbox forwarding ----------

Write-Host 'Checking mailbox forwarding...' -ForegroundColor Cyan
$accepted = @(Get-AcceptedDomain | ForEach-Object { ([string]$_.DomainName).ToLower() })
$mailboxes = @(Get-EXOMailbox -ResultSize Unlimited -Properties ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward)
# Mailbox type by every name a permission cmdlet might print, so delegation rows can say whether it is a shared mailbox.
$typeOf = @{}
foreach ($m in $mailboxes) {
    foreach ($k in @($m.PrimarySmtpAddress, $m.Identity, $m.Name, $m.Alias, $m.UserPrincipalName)) {
        if ($k) { $typeOf[([string]$k).ToLower()] = [string]$m.RecipientTypeDetails }
    }
}
$fwdCount = 0
foreach ($m in $mailboxes) {
    $mt = [string]$m.RecipientTypeDetails
    $keep = if ($m.DeliverToMailboxAndForward) { 'keeps a copy' } else { 'keeps no copy' }
    if ($m.ForwardingSmtpAddress) {
        $fwdCount++
        $addr = ([string]$m.ForwardingSmtpAddress) -replace '^smtp:', ''
        $domain = ($addr -split '@')[-1].ToLower()
        if ($domain -in $accepted) {
            Add-Finding 'REVIEW' 'Mailbox forwarding' $m.PrimarySmtpAddress 'ForwardingSmtpAddress' $addr "Forwards all mail to an internal address ($keep)." $mt
        } else {
            Add-Finding 'HIGH' 'Mailbox forwarding' $m.PrimarySmtpAddress 'ForwardingSmtpAddress' $addr "Forwards all mail to an outside address ($keep). Confirm someone asked for this." $mt
        }
    }
    if ($m.ForwardingAddress) {
        $fwdCount++
        Add-Finding 'REVIEW' 'Mailbox forwarding' $m.PrimarySmtpAddress 'ForwardingAddress' ([string]$m.ForwardingAddress) "Forwards all mail to a recipient object ($keep). Check whether that is a mail contact outside the tenant." $mt
    }
}
if (-not $fwdCount) {
    Add-Finding 'OK' 'Mailbox forwarding' 'All mailboxes' 'ForwardingSmtpAddress / ForwardingAddress' 'None set' ("None of the {0} mailboxes forward mail at mailbox level. Inbox rules are a separate check: Invoke-InboxRuleSweep.ps1." -f $mailboxes.Count)
}

# ---------- 6. Delegations ----------

if ($SkipDelegations) {
    Write-Host 'Delegations skipped (-SkipDelegations).' -ForegroundColor DarkGray
} else {
    Write-Host ("Checking Full Access on {0} mailboxes (the slow part)..." -f $mailboxes.Count) -ForegroundColor Cyan
    $i = 0
    $permFailed = 0
    foreach ($m in $mailboxes) {
        $i++
        if ($mailboxes.Count -gt 20) { Write-Progress -Activity 'Full Access' -Status $m.PrimarySmtpAddress -PercentComplete (100 * $i / $mailboxes.Count) }
        try {
            $perms = @(Get-EXOMailboxPermission -ExternalDirectoryObjectId $m.ExternalDirectoryObjectId -ErrorAction Stop)
        } catch {
            $permFailed++
            continue
        }
        foreach ($p in $perms) {
            if ($p.IsInherited -or $p.Deny) { continue }
            if ([string]$p.User -match '^NT AUTHORITY\\SELF$|^S-1-5-') { continue }
            if ([string]$p.AccessRights -notmatch 'FullAccess') { continue }
            Add-Finding 'REVIEW' 'Full Access' $m.PrimarySmtpAddress 'Delegate' ([string]$p.User) 'Can open and read this mailbox. Check the person still needs it, especially after someone leaves.' ([string]$m.RecipientTypeDetails)
        }
    }
    Write-Progress -Activity 'Full Access' -Completed
    if ($permFailed) { Write-Warning "Could not read Full Access on $permFailed mailbox(es). Those are missing from the CSV." }

    Write-Host 'Checking Send As...' -ForegroundColor Cyan
    foreach ($r in @(Get-EXORecipientPermission -ResultSize Unlimited)) {
        if ([string]$r.Trustee -match '^NT AUTHORITY\\SELF$|^S-1-5-') { continue }
        if ([string]$r.AccessRights -notmatch 'SendAs') { continue }
        Add-Finding 'REVIEW' 'Send As' $r.Identity 'Trustee' ([string]$r.Trustee) 'Can send mail as this mailbox, and the recipient sees no sign of it.' $typeOf[([string]$r.Identity).ToLower()]
    }
}

# ---------- Output ----------

# The SMTP AUTH check runs before the mailbox list exists, so fill in its mailbox type here.
foreach ($f in $Findings) {
    if (-not $f.MailboxType -and $f.Target -and $typeOf.ContainsKey(([string]$f.Target).ToLower())) { $f.MailboxType = $typeOf[([string]$f.Target).ToLower()] }
}

$order = @{ HIGH = 0; REVIEW = 1; OK = 2 }
$sorted = @($Findings | Sort-Object @{ e = { $order[$_.Severity] } }, Check, Target)
$csv = Join-Path $OutputPath 'mail-exposure.csv'
$sorted | Export-Csv -Path $csv -NoTypeInformation -Encoding $CsvEncoding

Write-Host ''
Write-Host '==== Mail exposure sweep ====' -ForegroundColor Cyan
Write-Host ("Mailboxes checked : {0}" -f $mailboxes.Count)
foreach ($s in 'HIGH', 'REVIEW', 'OK') {
    $n = @($sorted | Where-Object Severity -eq $s).Count
    $colour = switch ($s) { 'HIGH' { 'Red' } 'REVIEW' { 'Yellow' } default { 'Green' } }
    Write-Host ("{0,-18}: {1}" -f $s, $n) -ForegroundColor $colour
}

$review = @($sorted | Where-Object Severity -eq 'REVIEW')
if ($review.Count) {
    Write-Host ''
    Write-Host 'REVIEW by check:'
    foreach ($g in @($review | Group-Object Check | Sort-Object Count -Descending)) {
        $shared = @($g.Group | Where-Object MailboxType -eq 'SharedMailbox').Count
        $note = if ($shared -and $g.Name -in 'Full Access', 'Send As') { " ($shared on shared mailboxes, usually expected)" } else { '' }
        Write-Host ("  {0,-18}: {1}{2}" -f $g.Name, $g.Count, $note)
    }
}

$high = @($sorted | Where-Object Severity -eq 'HIGH')
if ($high.Count) {
    Write-Host ''
    $high | Select-Object Check, Target, Setting, Value | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
}

Write-Host ''
Write-Host 'Nothing was changed. Fix the HIGH lines first, and check with the owner before you remove forwarding or a delegation.' -ForegroundColor Cyan
Write-Host "Results: $csv"
