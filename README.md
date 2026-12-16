# M365 Inbox Rule Sweep

A free, **read-only** PowerShell script that checks every mailbox in a Microsoft 365 tenant for the inbox rules and forwarding that attackers leave behind after a business email compromise.

I wrote it after taking over a client tenant where a mailbox had forwarding rules nobody had noticed. No dashboard flagged them; you only find them by checking every mailbox.

If you just inherited a tenant: there's a free 5-page PDF on [the 7 mistakes that cause the most damage](https://asimakis2.gumroad.com/l/m365-7-mistakes?utm_source=github&utm_medium=readme-intro) in the first weeks.

## What it finds

| Check | Flagged as CRITICAL when |
|---|---|
| Inbox rules that forward or redirect mail | a recipient is outside your accepted domains |
| Inbox rules with no real name (`.`, `..`, a single symbol) | always, a common attacker habit |
| Inbox rules that filter on *invoice, payment, bank, wire, IBAN, password* | they also delete or move the mail |
| Inbox rules that delete mail or move it to RSS, Archive, Conversation History, Junk or Deleted Items | listed for review |
| Mailbox-level forwarding (`ForwardingSmtpAddress`) | the address is outside your accepted domains |
| Inbox rules created, changed or **deleted** in the last 180 days (with `-IncludeAuditLog`) | the rule forwarded outside, had no real name, or hid finance mail. A rule that was created and later deleted is marked as such |

It reads only. It never changes a rule, a mailbox or a setting.

The repo has two more free scripts: [`Get-AppPermissionSweep.ps1`](#second-script-app-permission-sweep) lists apps holding Global Admin level or tenant-wide permissions, and [`Get-MailExposureSweep.ps1`](#third-script-mail-exposure-sweep) checks Direct Send, SMTP AUTH, forwarding and mailbox delegations.

> Taking over a whole tenant? This sweep is one check from my [M365 Tenant Security Kit](https://asimakis2.gumroad.com/l/oucrdq?code=LAUNCH30&utm_source=github&utm_medium=readme-top). Start with the free PDF, [The 7 mistakes when you inherit a Microsoft 365 tenant](https://asimakis2.gumroad.com/l/m365-7-mistakes?utm_source=github&utm_medium=readme-top). More on the kit [below](#the-full-first-week-audit).

## Requirements

- PowerShell 7 (Windows PowerShell 5.1 also works)
- The Exchange Online module: `Install-Module ExchangeOnlineManagement -Scope CurrentUser`
- An account with the **Exchange Administrator** role, or a custom Exchange role group that includes `Get-InboxRule`
- For `-IncludeAuditLog`: the **Audit Logs** or **View-Only Audit Logs** role as well

> **Global Reader is not enough.** `Get-InboxRule` doesn't work for Global Reader or View-Only Organization Management. A script that hides errors (`-ErrorAction SilentlyContinue`) then returns an empty list, and the tenant *looks* clean. This script fails loudly instead: if the first mailboxes can't be read it stops, and any mailbox it couldn't read is listed in `mailboxes-not-read.csv`. Activate Exchange Administrator just for the sweep (PIM if you have it), then let it expire.

## Install

From the [PowerShell Gallery](https://www.powershellgallery.com/packages/Invoke-InboxRuleSweep):

```powershell
Install-Script -Name Invoke-InboxRuleSweep -Scope CurrentUser
```

Or download `Invoke-InboxRuleSweep.ps1` from this repo.

## Run it

```powershell
Invoke-InboxRuleSweep.ps1 -UserPrincipalName admin@contoso.com
```

If you downloaded the file instead, run it from its folder: `.\Invoke-InboxRuleSweep.ps1 -UserPrincipalName admin@contoso.com`

Already connected with `Connect-ExchangeOnline`? Add `-SkipConnect`. Choose the output folder with `-OutputPath`.

Large tenants take a while: it makes one `Get-InboxRule` call per mailbox.

### Rules that were already deleted

`Get-InboxRule` only shows rules that exist now. An attacker who removed their rule before you looked won't show up. Add `-IncludeAuditLog` to also search the unified audit log:

```powershell
Invoke-InboxRuleSweep.ps1 -UserPrincipalName admin@contoso.com -IncludeAuditLog
```

It searches the last 180 days (change it with `-AuditDays`, up to 365) for `New-InboxRule`, `Set-InboxRule`, `Remove-InboxRule` and `UpdateInboxRules`. The last one is how rules made in Outlook desktop are logged, and it's the one people forget. Each change is checked with the same rules as above, and a rule that was created and later deleted is marked.

An empty audit result only means something if auditing was on, so the script checks first and warns you when:

- your account can't run `Search-UnifiedAuditLog` (missing audit role): the check says NOT RUN instead of zero
- unified audit logging is off (`Get-AdminAuditLogConfig`)
- mailbox auditing is disabled for the organisation (`Get-OrganizationConfig`), so Outlook desktop changes were never logged

Audit (Standard) keeps 180 days. E5 users keep Exchange events for a year.

## What this script doesn't cover

It looks at inbox rules and forwarding, nothing else. When I take over a tenant, this is what else I check in the first week:

- who holds Global Admin and the other admin roles, including old accounts, shared admin@ accounts and partner access
- sign-ins that no Conditional Access policy checked, and the groups excluded from MFA
- your own domain on a spam allow-list, which lets anyone email as the CEO straight to the inbox
- whether logs are kept long enough to investigate anything

App permissions and mail settings are covered by the [second](#second-script-app-permission-sweep) and [third](#third-script-mail-exposure-sweep) scripts below. The rest is in TenantAudit.ps1, part of the paid [M365 Tenant Security Kit](https://asimakis2.gumroad.com/l/microsoft-365-security-audit-kit?utm_source=github&utm_medium=readme-gaps). It's read-only too. Not ready for that? The [free 5-page PDF](https://asimakis2.gumroad.com/l/m365-7-mistakes?utm_source=github&utm_medium=readme-gaps) covers the 7 mistakes that do the most damage in the first weeks.

## Output

A folder named `InboxRuleSweep-<date>` with:

- `inbox-rules-suspicious.csv`: every flagged rule, with severity, mailbox, rule name and the reason it was flagged
- `mailbox-forwarding.csv`: every mailbox with forwarding set, marked internal or external
- `mailboxes-not-read.csv`: only if some mailboxes could not be read
- `rules-with-errors.csv`: only if `Get-InboxRule` reports damaged rules ("contains errors"). Those can't be fully read, so check them in Outlook on the web
- `audit-inbox-rule-changes.csv`: with `-IncludeAuditLog`, every inbox rule change found, with time (UTC), who made it, client IP, severity and why it was flagged. Deletions and Outlook desktop changes are often logged with a rule ID instead of a name, so there is a `RuleId` column too

The CSV files are UTF-8 with BOM, so Excel shows non-English rule names correctly.

A summary prints on screen, with CRITICAL items in red.

## Found something?

Treat the mailbox as compromised until you can explain every flagged item:

1. Revoke the user's sessions and reset the password.
2. Remove the rule or the forwarding. Export it to the CSV first; you already have it as evidence.
3. Run a message trace for what was forwarded or deleted.
4. Call (don't email) anyone who received a payment-change request from that mailbox.
5. Check how the attacker got in: sign-in logs, MFA registrations, app consents.

## Notes

- `-IncludeHidden` is used so that rules created through MAPI and system rules are included. Newer Exchange Online builds show most of these without the switch, but the sweep is worth running either way: the danger is rules nobody checks, visible or not. The built-in "Junk E-mail Rule" is skipped unless it forwards, redirects or deletes.
- Some flagged rules will be legitimate (a user who files newsletters into Archive). The CSV tells you *why* each rule was flagged so you can confirm it with the mailbox owner quickly.
- This is one check, not a full tenant audit.

## Second script: app permission sweep

`Get-AppPermissionSweep.ps1` lists the apps in the tenant that hold admin-level or tenant-wide permissions. Application permissions work without any signed-in user, so they never see MFA or Conditional Access. An app with `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All` or `Application.ReadWrite.All` can give itself anything else, so it's effectively a Global Admin.

It checks:

| Where | Flagged |
|---|---|
| Microsoft Graph application permissions | Global Admin level (role management, app management, directory, users, MFA methods, Conditional Access, domains) and tenant-wide mail, files, sites and chats |
| Exchange Online | `full_access_as_app` (every mailbox through EWS), `Exchange.ManageAsApp`, mail permissions |
| SharePoint Online | `Sites.*.All` |
| Azure AD Graph (legacy) | the write permissions, if the old API is still in the tenant |
| Directory roles | any role held by an app, for example Global Administrator or Exchange Administrator |

Severity: **CRITICAL** for Global Admin level access held by an app from another tenant without a verified publisher, or for Global Administrator / Privileged Role Administrator / Privileged Authentication Administrator held by an app. **HIGH** for other admin-level access, **REVIEW** for tenant-wide data access. Microsoft's own first-party apps are left out (add `-IncludeMicrosoftApps` to list them).

```powershell
.\Get-AppPermissionSweep.ps1
```

It needs the Microsoft Graph PowerShell modules (`Install-Module Microsoft.Graph -Scope CurrentUser`) and an account that can consent to `Application.Read.All` and `Directory.Read.All` (Global Reader is enough for reading). Run it in PowerShell 7 or a normal console: `Connect-MgGraph` fails in PowerShell ISE. Already connected? Add `-SkipConnect`.

Output: `app-permissions.csv` with the app, who owns it (this tenant, another tenant or Microsoft), the verified publisher, the permission, when it was granted and why it matters. It reads only.

For each app, ask who owns it, whether it's still used and whether it needs that scope. A backup tool with `Files.ReadWrite.All` is normal. A reporting tool with `Directory.ReadWrite.All` is worth asking about. A recent grant on an app nobody remembers: check the audit log for who consented.

## Third script: mail exposure sweep

`Get-MailExposureSweep.ps1` checks the Exchange Online settings that let mail leak out or let fake mail in. It reads only.

| Check | Flagged |
|---|---|
| Direct Send | `RejectDirectSend` is off, so any server can deliver mail "from" your own domain to your users without signing in |
| SMTP AUTH | on for the whole organisation, and every mailbox where it's switched on one by one |
| Mailbox auditing | `AuditDisabled` is true |
| Auto-forwarding | outbound spam policies set to `On` (HIGH) or left on `Automatic` (REVIEW) |
| Mailbox forwarding | `ForwardingSmtpAddress` to a domain you don't own (HIGH), internal forwarding and `ForwardingAddress` (REVIEW) |
| Delegations | Full Access and Send As held on someone else's mailbox |

```powershell
.\Get-MailExposureSweep.ps1
```

It needs the ExchangeOnlineManagement module and an account that can read Exchange configuration (Global Reader or View-Only Organization Management is enough). Already connected? Add `-SkipConnect`. On a big tenant, `-SkipDelegations` skips the per-mailbox Full Access check, which is the slow part.

Output: `mail-exposure.csv` with every check, including the ones that passed (OK), so you can run it again next month and compare. A `MailboxType` column shows whether a delegation or forward is on a user or a shared mailbox, and the console summary breaks the REVIEW lines down by check.

Before you turn on `RejectDirectSend` or turn off SMTP AUTH, find out what still uses them. It's usually a scanner, a printer or an old app sending invoices.

## The full first-week audit

This sweep is one part of the **M365 Tenant Security Kit** I put together for tenants we take over from another provider. The kit includes:

- a 37-page runbook: the first hour, admin access, apps, an 11-policy Conditional Access set, mail and tenant defaults
- **TenantAudit.ps1**: a read-only audit covering this sweep plus admin sprawl, risky app permissions, sign-ins no Conditional Access policy checked, mail and DNS settings, saved as CSV evidence
- **New-TenantReport.ps1**: turns the audit into a client-ready before/after report
- a Conditional Access deployer (report-only), baseline script, KQL alerts and templates

**Free sample:** [The 7 mistakes when you inherit a Microsoft 365 tenant](https://asimakis2.gumroad.com/l/m365-7-mistakes?utm_source=github&utm_medium=readme) (PDF)

**The full kit:** [M365 Tenant Security Kit](https://asimakis2.gumroad.com/l/oucrdq?code=LAUNCH30&utm_source=github&utm_medium=readme). The launch code **LAUNCH30** takes 30% off for the first 25 buyers, until 31 December.

## Feedback

Issues and pull requests are welcome, especially if the script breaks on your tenant or flags something it shouldn't.

## Licence

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Read the script before you run it.

Microsoft, Microsoft 365 and Exchange Online are trademarks of the Microsoft group of companies. This project is independent and not affiliated with or endorsed by Microsoft.
