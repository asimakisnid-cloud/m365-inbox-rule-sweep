<#PSScriptInfo

.VERSION 1.1.2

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
1.1.2: Damaged-rule warnings from Get-InboxRule are captured from the warning stream (1.1.1 could hide them without saving them). RuleId 0 on newly created Outlook rules is left blank.
1.1.1: CSV files open correctly in Excel with non-English text (UTF-8 with BOM). Audit results get a RuleId column, UTC time and client IP without port. Rules that Get-InboxRule reports as broken are saved to rules-with-errors.csv.
1.1.0: New -IncludeAuditLog switch. Searches the unified audit log for inbox rules that were created, changed or deleted (New-InboxRule, Set-InboxRule, Remove-InboxRule, UpdateInboxRules), so rules removed before you looked still show up. Checks that auditing is on and that your account can search it.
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

    With -IncludeAuditLog it also searches the unified audit log for inbox rules that were created,
    changed or deleted in the last 180 days (New-InboxRule, Set-InboxRule, Remove-InboxRule and
    UpdateInboxRules, the Outlook desktop one). This finds rules an attacker removed before you looked.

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

.PARAMETER IncludeAuditLog
    Also search the unified audit log for inbox rule changes. Needs the Audit Logs or View-Only Audit Logs
    role. The script checks that the search cmdlet is available and that audit logging is switched on,
    and says so instead of reporting nothing.

.PARAMETER AuditDays
    How many days back to search (1-365, default 180). Audit (Standard) keeps 180 days; E5 users keep
    Exchange events for a year.

.EXAMPLE
    .\Invoke-InboxRuleSweep.ps1 -UserPrincipalName admin@contoso.com

.EXAMPLE
    .\Invoke-InboxRuleSweep.ps1 -UserPrincipalName admin@contoso.com -IncludeAuditLog

.NOTES
    Requires PowerShell 7+ (Windows PowerShell 5.1 also works) and the ExchangeOnlineManagement module:
    Install-Module ExchangeOnlineManagement -Scope CurrentUser
    MIT licence. No warranty. Read it before you run it.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) ("InboxRuleSweep-" + (Get-Date -Format 'yyyyMMdd-HHmm'))),
    [string]$UserPrincipalName,
    [switch]$SkipConnect,
    [switch]$IncludeAuditLog,
    [ValidateRange(1, 365)]
    [int]$AuditDays = 180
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
$BrokenRules = New-Object System.Collections.Generic.List[object]
$n = 0
foreach ($m in $Mailboxes) {
    $n++
    if ($n % 25 -eq 0) { Write-Host "  $n / $($Mailboxes.Count) mailboxes" -ForegroundColor DarkGray }
    try {
        # Merge the warning stream into the output so "rule contains errors" warnings are saved, not lost.
        # Anything not captured this way still prints on screen as before.
        $raw = @(Get-InboxRule -Mailbox $m.UserPrincipalName -IncludeHidden -ErrorAction Stop 3>&1)
        $mbRules = @($raw | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] })
        foreach ($w in @($raw | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })) {
            $BrokenRules.Add([pscustomobject]@{ Mailbox = $m.UserPrincipalName; Warning = $w.Message })
        }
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

# 3. Optional: inbox rule changes in the unified audit log (finds rules that were already deleted)
function Get-Prop {
    param($Object, [string]$Name)
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name }
}
$AuditEvents   = New-Object System.Collections.Generic.List[object]
$AuditWarnings = New-Object System.Collections.Generic.List[string]
$AuditStatus   = 'Not run (add -IncludeAuditLog to search for deleted rules)'
if ($IncludeAuditLog) {
    Write-Host "Searching the audit log for inbox rule changes (last $AuditDays days)..." -ForegroundColor Cyan
    if (-not (Get-Command Search-UnifiedAuditLog -ErrorAction SilentlyContinue)) {
        $AuditStatus = 'NOT RUN: this account cannot run Search-UnifiedAuditLog. Add the Audit Logs or View-Only Audit Logs role and re-run.'
    }
    else {
        try {
            if (-not (Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled) {
                $AuditWarnings.Add('Unified audit logging is OFF (Get-AdminAuditLogConfig). Nothing was recorded, so an empty result proves nothing.')
            }
        }
        catch { $AuditWarnings.Add("Could not read Get-AdminAuditLogConfig: $($_.Exception.Message)") }
        try {
            if ((Get-OrganizationConfig).AuditDisabled) {
                $AuditWarnings.Add('Mailbox auditing is disabled for the organisation (Get-OrganizationConfig AuditDisabled = True). Rules made in Outlook desktop (UpdateInboxRules) are not logged.')
            }
        }
        catch { $AuditWarnings.Add("Could not read Get-OrganizationConfig: $($_.Exception.Message)") }

        $start   = (Get-Date).AddDays(-$AuditDays)
        $end     = Get-Date
        $session = [guid]::NewGuid().ToString()
        $records = New-Object System.Collections.Generic.List[object]
        while ($true) {
            $page = @(Search-UnifiedAuditLog -StartDate $start -EndDate $end `
                    -Operations New-InboxRule, Set-InboxRule, Remove-InboxRule, UpdateInboxRules `
                    -SessionId $session -SessionCommand ReturnLargeSet -ResultSize 5000)
            if (-not $page.Count) { break }
            if ((Get-Prop $page[0] 'ResultIndex') -eq -1) {
                $AuditWarnings.Add('The audit search returned an incomplete result (ResultIndex -1). Re-run the script.')
                break
            }
            foreach ($rec in $page) { $records.Add($rec) }
            $total = Get-Prop $page[0] 'ResultCount'
            if (($total -and $records.Count -ge $total) -or $records.Count -ge 50000) { break }
        }
        if ($records.Count -ge 50000) { $AuditWarnings.Add('Hit the 50,000 record limit. Re-run with a smaller -AuditDays.') }

        $changeNames = @{ 'New-InboxRule' = 'Created'; 'Set-InboxRule' = 'Changed'; 'Remove-InboxRule' = 'Deleted'
            'AddMailboxRule' = 'Created'; 'ModifyMailboxRule' = 'Changed'; 'RemoveMailboxRule' = 'Deleted' }
        foreach ($rec in $records) {
            try { $d = "$($rec.AuditData)" | ConvertFrom-Json } catch { continue }
            $p = @{}
            foreach ($pair in @(Get-Prop $d 'Parameters') + @(Get-Prop $d 'OperationProperties')) {
                $pn = Get-Prop $pair 'Name'
                if ($pn) { $p["$pn"] = "$(Get-Prop $pair 'Value')" }
            }
            $op       = "$($rec.Operations)"
            $objectId = "$(Get-Prop $d 'ObjectId')"
            $ruleName = if ($p['Name']) { $p['Name'] } elseif ($p['RuleName']) { $p['RuleName'] }
                        elseif ($p['Identity']) { ($p['Identity'] -split '\\')[-1] } elseif ($objectId) { ($objectId -split '\\')[-1] } else { '' }
            # Remove-InboxRule and Outlook desktop changes often log only a numeric rule ID, not the name.
            $ruleId = "$($p['RuleId'])"
            if ($ruleId -eq '0') { $ruleId = '' }
            if ($ruleName -match '^\d{6,}$') { $ruleId = $ruleName; $ruleName = '' }
            $ip = if (Get-Prop $d 'ClientIP') { "$(Get-Prop $d 'ClientIP')" } else { "$(Get-Prop $d 'ClientIPAddress')" }
            if ($ip -match '^(\d{1,3}(\.\d{1,3}){3}):\d+$') { $ip = $Matches[1] } elseif ($ip -match '^\[(.+)\]:\d+$') { $ip = $Matches[1] }
            $utc = Get-Prop $d 'CreationTime'
            $time = try { ([datetime]$utc).ToString('yyyy-MM-dd HH:mm:ss') } catch { "$($rec.CreationDate)" }
            $mailbox  = if ($p['Mailbox']) { $p['Mailbox'] } elseif (Get-Prop $d 'MailboxOwnerUPN') { "$(Get-Prop $d 'MailboxOwnerUPN')" } else { "$($rec.UserIds)" }
            $change   = if ($op -eq 'UpdateInboxRules') { $changeNames["$($p['RuleOperation'])"] } else { $changeNames[$op] }
            if (-not $change) { $change = 'Changed' }

            # Only the action fields count for forwarding, so a rule *from* an outside sender is not flagged.
            $actionText = ($p.Keys | Where-Object { $_ -match '^(ForwardTo|ForwardAsAttachmentTo|RedirectTo|RuleActions)$' } | ForEach-Object { $p[$_] }) -join ' '
            $wordText   = ($p.Keys | Where-Object { $_ -match 'Words|RuleCondition' } | ForEach-Object { $p[$_] }) -join ' '
            $external   = @([regex]::Matches($actionText, "[A-Za-z0-9._%+'-]+@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)") |
                    Where-Object { $_.Groups[1].Value.ToLower() -notin $AcceptedDomains } | ForEach-Object { $_.Value } | Select-Object -Unique)
            $deletes    = ($p['DeleteMessage'] -eq 'True') -or ($p['RuleActions'] -match 'Delete')
            $moves      = ("$($p['MoveToFolder'])" -match $HiddenFolders) -or ("$($p['RuleActions'])" -match $HiddenFolders)
            $finance    = $wordText -match $FinanceWords
            $noName     = $ruleName -and $ruleName -match $BlankishName

            $reasons = New-Object System.Collections.Generic.List[string]
            if ($external.Count) { $reasons.Add("forwards/redirects outside the organisation ($($external -join ', '))") }
            if ($deletes)        { $reasons.Add('deletes mail') }
            if ($moves)          { $reasons.Add('moves mail to a folder people rarely check') }
            if ($finance)        { $reasons.Add('filters on finance/password words') }
            if ($noName)         { $reasons.Add('has no real name') }
            $critical = $external.Count -or $noName -or ($finance -and ($deletes -or $moves))

            $AuditEvents.Add([pscustomobject]@{
                    Severity  = if ($critical) { 'CRITICAL' } elseif ($reasons.Count) { 'Review' } else { 'Info' }
                    TimeUTC   = $time
                    Change    = $change
                    Mailbox   = $mailbox
                    RuleName  = $ruleName
                    RuleId    = if ($ruleId) { "ID $ruleId" } else { '' }
                    Actor     = "$($rec.UserIds)"
                    ClientIP  = $ip
                    Operation = $op
                    Why       = $reasons -join '; '
                    Details   = (((($p.Keys | Sort-Object | ForEach-Object { "$_=$($p[$_])" }) -join ' | ') -replace '[\r\n]+', ' ') |
                        ForEach-Object { if ($_.Length -gt 1000) { $_.Substring(0, 1000) + '...' } else { $_ } })
                })
        }

        # A rule that was created and later deleted is what this check is for: mark the deletion too.
        foreach ($g in ($AuditEvents | Where-Object RuleName | Group-Object Mailbox, RuleName)) {
            $created = @($g.Group | Where-Object Change -eq 'Created' | Sort-Object TimeUTC)
            $deleted = @($g.Group | Where-Object Change -eq 'Deleted' | Sort-Object TimeUTC)
            if ($created.Count -and $deleted.Count -and $deleted[-1].TimeUTC -ge $created[0].TimeUTC) {
                $worst = if (@($g.Group | Where-Object Severity -eq 'CRITICAL').Count) { 'CRITICAL' } else { 'Review' }
                foreach ($e in $deleted) {
                    $e.Why = (@($e.Why, 'rule was created and later deleted') | Where-Object { $_ }) -join '; '
                    if ($e.Severity -ne 'CRITICAL') { $e.Severity = $worst }
                }
            }
        }
        $AuditStatus = "Searched $AuditDays days: $($AuditEvents.Count) inbox rule change(s)"
    }
}

# 4. Save and summarise
# UTF-8 with BOM so Excel shows non-English rule names and words correctly.
$CsvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
function Save-Csv {
    param([object[]]$Rows, [string]$Name, [string[]]$Columns)
    $file = Join-Path $OutputPath $Name
    if (@($Rows).Count) { $Rows | Export-Csv $file -NoTypeInformation -Encoding $CsvEncoding }
    else { ($Columns | ForEach-Object { '"' + $_ + '"' }) -join ',' | Set-Content $file -Encoding $CsvEncoding }
}
Save-Csv $Rules 'inbox-rules-suspicious.csv' 'Severity', 'Mailbox', 'RuleName', 'Enabled', 'Why', 'ForwardTo', 'RedirectTo', 'MoveToFolder', 'Delete', 'Words', 'RuleIdentity'
Save-Csv $Forwarding 'mailbox-forwarding.csv' 'Mailbox', 'ForwardingSmtpAddress', 'ForwardingAddress', 'DeliverToMailboxAndForward', 'External'
if ($IncludeAuditLog) {
    Save-Csv @($AuditEvents | Sort-Object TimeUTC) 'audit-inbox-rule-changes.csv' 'Severity', 'TimeUTC', 'Change', 'Mailbox', 'RuleName', 'RuleId', 'Actor', 'ClientIP', 'Operation', 'Why', 'Details'
}
if ($Failed.Count) { $Failed | Export-Csv (Join-Path $OutputPath 'mailboxes-not-read.csv') -NoTypeInformation -Encoding $CsvEncoding }
if ($BrokenRules.Count) { $BrokenRules | Export-Csv (Join-Path $OutputPath 'rules-with-errors.csv') -NoTypeInformation -Encoding $CsvEncoding }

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
if ($BrokenRules.Count) {
    Write-Host ("NOTE: {0} rule(s) are damaged and could not be fully read (see rules-with-errors.csv). Open them in Outlook on the web, or delete and re-create them." -f $BrokenRules.Count) -ForegroundColor Yellow
}
$auditCrit = @($AuditEvents | Where-Object Severity -eq 'CRITICAL')
Write-Host ("Audit log         : {0}" -f $AuditStatus) -ForegroundColor $(if ($AuditStatus -like 'NOT RUN*') { 'Yellow' } elseif ($auditCrit.Count) { 'Red' } else { 'Gray' })
if ($IncludeAuditLog -and $AuditStatus -notlike 'NOT RUN*') {
    Write-Host ("CRITICAL rule changes in audit log : {0}" -f $auditCrit.Count) -ForegroundColor $(if ($auditCrit.Count) { 'Red' } else { 'Green' })
}
foreach ($w in $AuditWarnings) { Write-Host "WARNING: $w" -ForegroundColor Yellow }
foreach ($c in $crit) { Write-Host ("  [CRITICAL] {0}: '{1}' ({2})" -f $c.Mailbox, $c.RuleName, $c.Why) -ForegroundColor Red }
foreach ($f in $extFwd) { Write-Host ("  [CRITICAL] {0} forwards to {1}" -f $f.Mailbox, $f.ForwardingSmtpAddress) -ForegroundColor Red }
foreach ($a in $auditCrit) { Write-Host ("  [CRITICAL] {0}: rule '{1}' {2} {3} UTC by {4} ({5})" -f $a.Mailbox, $(if ($a.RuleName) { $a.RuleName } else { $a.RuleId }), $a.Change.ToLower(), $a.TimeUTC, $a.Actor, $a.Why) -ForegroundColor Red }
if ($crit.Count -or $extFwd.Count -or $auditCrit.Count) {
    Write-Host ''
    Write-Host 'Treat these mailboxes as compromised until you can explain each item: revoke sessions, reset the password,' -ForegroundColor Yellow
    Write-Host 'remove the rule or forwarding, run a message trace, and warn anyone who received payment-change emails.' -ForegroundColor Yellow
}
Write-Host ''
Write-Host "CSV files saved to: $OutputPath"
