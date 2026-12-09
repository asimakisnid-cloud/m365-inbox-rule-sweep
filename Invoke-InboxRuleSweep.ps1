<#PSScriptInfo

.VERSION 1.0.0

.GUID 758eaf1f-67d3-49d4-9cea-5830b6ff4d99

.AUTHOR asimakisnid-cloud

.COMPANYNAME

.COPYRIGHT (c) 2026 asimakisnid-cloud. MIT licence.

.TAGS ExchangeOnline Exchange M365 Office365 Microsoft365 Security InboxRules Forwarding BEC IncidentResponse Audit MSP

.LICENSEURI https://github.com/asimakisnid-cloud/m365-inbox-rule-sweep/blob/main/LICENSE

.PROJECTURI https://github.com/asimakisnid-cloud/m365-inbox-rule-sweep

.ICONURI

.EXTERNALMODULEDEPENDENCIES

.REQUIREDSCRIPTS

.EXTERNALSCRIPTDEPENDENCIES

.RELEASENOTES
1.0.0: First Gallery release. Read-only sweep of inbox rules and mailbox forwarding across all user and shared mailboxes, with CSV output.

.PRIVATEDATA

#>

<#
.SYNOPSIS
    Read-only sweep of every mailbox in an Exchange Online tenant for suspicious inbox rules and mailbox forwarding.

.DESCRIPTION
    Checks every user and shared mailbox for:
      - inbox rules that forward or redirect mail, delete it, move it to folders people rarely look at
        (RSS, Archive, Conversation History, Junk, Deleted Items), or filter on finance words
        (invoice, payment, bank, wire, IBAN, password)
      - inbox rules with no real name (".", "..", a single symbol), a common attacker habit
      - mailbox-level forwarding (ForwardingSmtpAddress / ForwardingAddress)

    The script only reads. It never changes a rule, a mailbox or a setting.
    Results are saved as CSV files and summarised on screen.

    Permissions: Get-InboxRule does NOT work for Global Reader or View-Only Organization Management.
    Use an account with the Exchange Administrator role (activate it just for the sweep), or a custom
    Exchange role group that includes Get-InboxRule. If the first mailboxes all fail, the script stops
    with an error instead of reporting a clean tenant.

.PARAMETER OutputPath
    Folder for the CSV files. Created if it does not exist.

.PARAMETER UserPrincipalName
    Optional admin UPN to pre-fill the sign-in prompt.

.PARAMETER SkipConnect
    Use an Exchange Online session you have already opened with Connect-ExchangeOnline.

.EXAMPLE
    .\Invoke-InboxRuleSweep.ps1 -UserPrincipalName admin@contoso.com

.NOTES
    Requires PowerShell 7+ (Windows PowerShell 5.1 also works) and the ExchangeOnlineManagement module:
    Install-Module ExchangeOnlineManagement -Scope CurrentUser
    MIT licence. No warranty. Read it before you run it.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) ("InboxRuleSweep-" + (Get-Date -Format 'yyyyMMdd-HHmm'))),
    [string]$UserPrincipalName,
    [switch]$SkipConnect
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$FinanceWords   = 'invoice|payment|bank|wire|iban|password|remittance'
$HiddenFolders  = 'RSS|Archive|Conversation History|Junk|Deleted'
$BlankishName   = '^[\.\s\W]{0,3}$'

if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    throw 'The ExchangeOnlineManagement module is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
}
if (-not $SkipConnect) {
    Write-Host 'Connecting to Exchange Online...' -ForegroundColor Cyan
    $connect = @{ ShowBanner = $false }
    if ($UserPrincipalName) { $connect.UserPrincipalName = $UserPrincipalName }
    Connect-ExchangeOnline @connect
}

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$AcceptedDomains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)".ToLower() })

function Get-ExternalRecipients {
    param([object[]]$Recipients)
    foreach ($r in @($Recipients)) {
        $text = "$r"
        if ($text -match 'SMTP:([^\]\s]+@([^\]\s]+))') {
            if ($Matches[2].ToLower() -notin $AcceptedDomains) { $Matches[1] }
        }
    }
}

Write-Host 'Loading mailboxes...' -ForegroundColor Cyan
$Mailboxes = @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, SharedMailbox `
        -Properties ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward)
Write-Host "  $($Mailboxes.Count) mailboxes" -ForegroundColor Gray

# 1. Mailbox-level forwarding
$Forwarding = @($Mailboxes | Where-Object { $_.ForwardingSmtpAddress -or $_.ForwardingAddress } | ForEach-Object {
        $smtp = "$($_.ForwardingSmtpAddress)" -replace '^smtp:', ''
        [pscustomobject]@{
            Mailbox                    = $_.UserPrincipalName
            ForwardingSmtpAddress      = $smtp
            ForwardingAddress          = "$($_.ForwardingAddress)"
            DeliverToMailboxAndForward = $_.DeliverToMailboxAndForward
            External                   = [bool]($smtp -and $smtp.Split('@')[-1].ToLower() -notin $AcceptedDomains)
        }
    })

# 2. Inbox rules, including hidden ones
$Rules = New-Object System.Collections.Generic.List[object]
$Failed = New-Object System.Collections.Generic.List[object]
$n = 0
foreach ($m in $Mailboxes) {
    $n++
    if ($n % 25 -eq 0) { Write-Host "  $n / $($Mailboxes.Count) mailboxes" -ForegroundColor DarkGray }
    try {
        $mbRules = @(Get-InboxRule -Mailbox $m.UserPrincipalName -IncludeHidden -ErrorAction Stop)
    }
    catch {
        $Failed.Add([pscustomobject]@{ Mailbox = $m.UserPrincipalName; Error = $_.Exception.Message })
        # An empty result must mean "no rules", never "could not read".
        if ($Failed.Count -ge 3 -and $Failed.Count -eq $n) {
            throw "Get-InboxRule failed for the first $n mailboxes, so no rules were checked. First error: $($Failed[0].Error). Global Reader and View-Only Organization Management cannot run Get-InboxRule. Re-run with Exchange Administrator (activate it just for the sweep) or a custom role group that includes Get-InboxRule."
        }
        continue
    }
    foreach ($r in $mbRules) {
        $isBuiltInJunk = $r.Name -eq 'Junk E-mail Rule' -and -not ($r.ForwardTo -or $r.ForwardAsAttachmentTo -or $r.RedirectTo -or $r.DeleteMessage)
        if ($isBuiltInJunk) { continue }

        $words    = @($r.SubjectOrBodyContainsWords) + @($r.SubjectContainsWords) + @($r.BodyContainsWords) | Where-Object { $_ }
        $wordText = $words -join ';'
        $external = @(Get-ExternalRecipients @($r.ForwardTo; $r.ForwardAsAttachmentTo; $r.RedirectTo))
        $reasons  = New-Object System.Collections.Generic.List[string]

        if ($external.Count)                                       { $reasons.Add('forwards/redirects outside the organisation') }
        elseif ($r.ForwardTo -or $r.ForwardAsAttachmentTo -or $r.RedirectTo) { $reasons.Add('forwards/redirects internally') }
        if ($r.DeleteMessage)                                      { $reasons.Add('deletes mail') }
        if ("$($r.MoveToFolder)" -match $HiddenFolders)            { $reasons.Add("moves mail to '$($r.MoveToFolder)'") }
        if ($wordText -match $FinanceWords)                        { $reasons.Add('filters on finance/password words') }
        if ("$($r.Name)" -match $BlankishName)                     { $reasons.Add('has no real name') }
        if (-not $reasons.Count) { continue }

        $critical = $external.Count -or ("$($r.Name)" -match $BlankishName) -or
            (($wordText -match $FinanceWords) -and ($r.DeleteMessage -or $r.MoveToFolder))

        $Rules.Add([pscustomobject]@{
                Severity     = if ($critical) { 'CRITICAL' } else { 'Review' }
                Mailbox      = $m.UserPrincipalName
                RuleName     = $r.Name
                Enabled      = $r.Enabled
                Why          = $reasons -join '; '
                ForwardTo    = (@($r.ForwardTo; $r.ForwardAsAttachmentTo) | Where-Object { $_ }) -join ';'
                RedirectTo   = (@($r.RedirectTo) | Where-Object { $_ }) -join ';'
                MoveToFolder = "$($r.MoveToFolder)"
                Delete       = $r.DeleteMessage
                Words        = $wordText
                RuleIdentity = "$($r.Identity)"
            })
    }
}

# 3. Save and summarise
function Save-Csv {
    param([object[]]$Rows, [string]$Name, [string[]]$Columns)
    $file = Join-Path $OutputPath $Name
    if (@($Rows).Count) { $Rows | Export-Csv $file -NoTypeInformation -Encoding UTF8 }
    else { ($Columns | ForEach-Object { '"' + $_ + '"' }) -join ',' | Set-Content $file -Encoding UTF8 }
}
Save-Csv $Rules 'inbox-rules-suspicious.csv' 'Severity', 'Mailbox', 'RuleName', 'Enabled', 'Why', 'ForwardTo', 'RedirectTo', 'MoveToFolder', 'Delete', 'Words', 'RuleIdentity'
Save-Csv $Forwarding 'mailbox-forwarding.csv' 'Mailbox', 'ForwardingSmtpAddress', 'ForwardingAddress', 'DeliverToMailboxAndForward', 'External'
if ($Failed.Count) { $Failed | Export-Csv (Join-Path $OutputPath 'mailboxes-not-read.csv') -NoTypeInformation -Encoding UTF8 }

$crit = @($Rules | Where-Object Severity -eq 'CRITICAL')
$extFwd = @($Forwarding | Where-Object External)

Write-Host ''
Write-Host '==== Inbox rule sweep ====' -ForegroundColor Cyan
Write-Host ("Mailboxes checked : {0} of {1}" -f ($Mailboxes.Count - $Failed.Count), $Mailboxes.Count)
Write-Host ("Rules to review   : {0}" -f $Rules.Count)
Write-Host ("CRITICAL rules    : {0}" -f $crit.Count) -ForegroundColor $(if ($crit.Count) { 'Red' } else { 'Green' })
Write-Host ("External mailbox forwarding : {0}" -f $extFwd.Count) -ForegroundColor $(if ($extFwd.Count) { 'Red' } else { 'Green' })
if ($Failed.Count) {
    Write-Host ("WARNING: {0} mailbox(es) could not be read. A mailbox that was not read is not a clean mailbox. See mailboxes-not-read.csv." -f $Failed.Count) -ForegroundColor Yellow
}
foreach ($c in $crit) { Write-Host ("  [CRITICAL] {0}: '{1}' ({2})" -f $c.Mailbox, $c.RuleName, $c.Why) -ForegroundColor Red }
foreach ($f in $extFwd) { Write-Host ("  [CRITICAL] {0} forwards to {1}" -f $f.Mailbox, $f.ForwardingSmtpAddress) -ForegroundColor Red }
if ($crit.Count -or $extFwd.Count) {
    Write-Host ''
    Write-Host 'Treat these mailboxes as compromised until you can explain each item: revoke sessions, reset the password,' -ForegroundColor Yellow
    Write-Host 'remove the rule or forwarding, run a message trace, and warn anyone who received payment-change emails.' -ForegroundColor Yellow
}
Write-Host ''
Write-Host "CSV files saved to: $OutputPath"
