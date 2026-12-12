<#PSScriptInfo

.VERSION 1.0.0

.GUID 3c8e5b6a-2f41-4d7e-9a6c-1e0b7d54f2a9

.AUTHOR asimakisnid-cloud

.COMPANYNAME

.COPYRIGHT (c) 2026 asimakisnid-cloud. MIT licence.

.TAGS EntraID AzureAD MicrosoftGraph M365 Microsoft365 Security AppPermissions ServicePrincipal OAuth Audit MSP

.LICENSEURI https://github.com/asimakisnid-cloud/m365-inbox-rule-sweep/blob/main/LICENSE

.PROJECTURI https://github.com/asimakisnid-cloud/m365-inbox-rule-sweep

.ICONURI

.EXTERNALMODULEDEPENDENCIES Microsoft.Graph.Authentication,Microsoft.Graph.Applications,Microsoft.Graph.Identity.DirectoryManagement

.REQUIREDSCRIPTS

.EXTERNALSCRIPTDEPENDENCIES

.RELEASENOTES
1.0.0: First release. Read-only sweep of application permissions on Microsoft Graph, Exchange Online, SharePoint Online and the legacy Azure AD Graph, plus directory roles held by service principals, with CSV output.

.PRIVATEDATA

#>

<#
.SYNOPSIS
    Read-only sweep of the apps in a Microsoft 365 tenant that hold admin-level or tenant-wide data permissions.

.DESCRIPTION
    Lists every service principal (enterprise app) that holds:
      - an application permission that works like Global Admin, for example RoleManagement.ReadWrite.Directory,
        AppRoleAssignment.ReadWrite.All or Application.ReadWrite.All (the app can give itself anything else)
      - an application permission that reaches every mailbox, file or site, for example Mail.ReadWrite,
        full_access_as_app or Sites.FullControl.All
      - a directory role (Global Administrator, Exchange Administrator and so on)

    It covers Microsoft Graph, Office 365 Exchange Online, SharePoint Online and the legacy Azure AD Graph.
    Application permissions work without any user signed in, so they never see MFA or Conditional Access.

    Each finding is rated:
      CRITICAL  Global Admin level access held by an app from another tenant without a verified publisher,
                or a Global Administrator / Privileged Role Administrator / Privileged Authentication
                Administrator role held by any app that isn't Microsoft's own
      HIGH      other Global Admin level permissions and other directory roles
      REVIEW    tenant-wide mail, file, site or chat access
      INFO      the same permissions held by Microsoft's own first-party apps

    The script only reads. It never changes an app, a permission or a setting.

    Permissions: Application.Read.All and Directory.Read.All (Global Reader is enough).

.PARAMETER OutputPath
    Folder for the CSV output. Default: .\AppPermissionSweep-<date>

.PARAMETER SkipConnect
    Use an existing Connect-MgGraph session with the scopes above.

.PARAMETER IncludeMicrosoftApps
    Also write Microsoft first-party apps to the CSV (rated INFO). They are left out by default.

.EXAMPLE
    .\Get-AppPermissionSweep.ps1

.EXAMPLE
    Connect-MgGraph -Scopes Application.Read.All,Directory.Read.All -TenantId contoso.onmicrosoft.com
    .\Get-AppPermissionSweep.ps1 -SkipConnect -OutputPath C:\Temp\contoso-apps

.NOTES
    Run it in PowerShell 7 or a normal Windows PowerShell console. Connect-MgGraph fails in PowerShell ISE
    with "An error occurred when writing to a listener".
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) ("AppPermissionSweep-{0}" -f (Get-Date -Format 'yyyy-MM-dd-HHmm'))),
    [switch]$SkipConnect,
    [switch]$IncludeMicrosoftApps
)

$ErrorActionPreference = 'Stop'
$CsvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

# ---------- What counts as risky ----------

# Tenants that own Microsoft's first-party apps.
$MicrosoftTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')

$Resources = [ordered]@{
    '00000003-0000-0000-c000-000000000000' = 'Microsoft Graph'
    '00000002-0000-0ff1-ce00-000000000000' = 'Exchange Online'
    '00000003-0000-0ff1-ce00-000000000000' = 'SharePoint Online'
    '00000002-0000-0000-c000-000000000000' = 'Azure AD Graph (legacy)'
}

# Tier 0: works like Global Admin. The first three let the app grant itself anything else.
$Tier0 = @{
    'Microsoft Graph'         = @('RoleManagement.ReadWrite.Directory', 'AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All',
                                  'Directory.ReadWrite.All', 'User.ReadWrite.All', 'UserAuthenticationMethod.ReadWrite.All',
                                  'Policy.ReadWrite.ConditionalAccess', 'Domain.ReadWrite.All')
    'Exchange Online'         = @('Exchange.ManageAsApp')
    'SharePoint Online'       = @()
    'Azure AD Graph (legacy)' = @('Directory.ReadWrite.All', 'Application.ReadWrite.All', 'Domain.ReadWrite.All')
}

# Tier 1: tenant-wide data access.
$Tier1 = @{
    'Microsoft Graph'         = @('Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.ReadWrite',
                                  'Files.Read.All', 'Files.ReadWrite.All', 'Sites.Read.All', 'Sites.ReadWrite.All',
                                  'Sites.Manage.All', 'Sites.FullControl.All', 'Chat.Read.All', 'Chat.ReadWrite.All',
                                  'ChannelMessage.Read.All', 'Notes.ReadWrite.All')
    'Exchange Online'         = @('full_access_as_app', 'Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.ReadWrite')
    'SharePoint Online'       = @('Sites.Read.All', 'Sites.ReadWrite.All', 'Sites.Manage.All', 'Sites.FullControl.All')
    'Azure AD Graph (legacy)' = @()
}

$TopRoles = @('Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator')

$Why = @{
    'RoleManagement.ReadWrite.Directory'     = 'Can give itself or any app any directory role, including Global Administrator.'
    'AppRoleAssignment.ReadWrite.All'        = 'Can grant itself any other application permission.'
    'Application.ReadWrite.All'              = 'Can add credentials to any app, including apps that already hold admin permissions.'
    'Directory.ReadWrite.All'                = 'Can change users, groups and most directory settings.'
    'User.ReadWrite.All'                     = 'Can change any user, including resetting what they sign in with.'
    'UserAuthenticationMethod.ReadWrite.All' = 'Can register or remove MFA methods for any user.'
    'Policy.ReadWrite.ConditionalAccess'     = 'Can switch Conditional Access policies off.'
    'Domain.ReadWrite.All'                   = 'Can add a federated domain, which allows forged sign-ins.'
    'Exchange.ManageAsApp'                   = 'Unattended Exchange administration. Check which Exchange role the app holds.'
    'full_access_as_app'                     = 'Full access to every mailbox through EWS.'
}

function Get-Why {
    param($Permission, $Tier)
    if ($Why.ContainsKey($Permission)) { return $Why[$Permission] }
    if ($Tier -eq 0) { return 'Admin-level access without any signed-in user.' }
    if ($Permission -like 'Mail*') { return 'Access to every mailbox in the tenant.' }
    if ($Permission -like 'Chat*' -or $Permission -like 'ChannelMessage*') { return 'Access to every Teams chat or channel message.' }
    return 'Access to every file or site in the tenant.'
}

function Save-Csv {
    param($Rows, $Name)
    $path = Join-Path $OutputPath $Name
    $Rows | Export-Csv -Path $path -NoTypeInformation -Encoding $CsvEncoding
    return $path
}

# ---------- Connect ----------

if (-not $SkipConnect) {
    foreach ($m in 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Applications', 'Microsoft.Graph.Identity.DirectoryManagement') {
        if (-not (Get-Module -ListAvailable -Name $m)) {
            throw "Module $m is missing. Install it with: Install-Module Microsoft.Graph -Scope CurrentUser"
        }
    }
    Connect-MgGraph -Scopes 'Application.Read.All', 'Directory.Read.All' -NoWelcome
}
$ctx = Get-MgContext
if (-not $ctx) { throw 'Not connected to Microsoft Graph. Run without -SkipConnect, or connect first.' }
$ThisTenant = $ctx.TenantId

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
Write-Host "Tenant: $ThisTenant" -ForegroundColor Cyan

# ---------- Service principal details, cached ----------

$SpCache = @{}
function Get-SpInfo {
    param($Id)
    if (-not $SpCache.ContainsKey($Id)) {
        try {
            $sp = Get-MgServicePrincipal -ServicePrincipalId $Id -Property 'id,displayName,appId,appOwnerOrganizationId,verifiedPublisher,accountEnabled,servicePrincipalType'
        } catch {
            $sp = $null
        }
        $owner = if (-not $sp -or -not $sp.AppOwnerOrganizationId) { 'Unknown' }
                 elseif ([string]$sp.AppOwnerOrganizationId -in $MicrosoftTenants) { 'Microsoft' }
                 elseif ([string]$sp.AppOwnerOrganizationId -eq [string]$ThisTenant) { 'This tenant' }
                 else { 'Other tenant' }
        $SpCache[$Id] = [pscustomobject]@{
            AppId     = if ($sp) { $sp.AppId } else { '' }
            Owner     = $owner
            Publisher = if ($sp -and $sp.VerifiedPublisher -and $sp.VerifiedPublisher.DisplayName) { $sp.VerifiedPublisher.DisplayName } else { '' }
            Enabled   = if ($sp) { $sp.AccountEnabled } else { '' }
            Type      = if ($sp) { $sp.ServicePrincipalType } else { '' }
        }
    }
    return $SpCache[$Id]
}

$Findings = [System.Collections.Generic.List[object]]::new()
$Skipped = [System.Collections.Generic.List[object]]::new()

function Add-Finding {
    param($Severity, $App, $Info, $Resource, $Permission, $Kind, $Granted, $Reason)
    $Findings.Add([pscustomobject]@{
        Severity   = $Severity
        App        = $App
        AppId      = $Info.AppId
        Owner      = $Info.Owner
        Publisher  = if ($Info.Publisher) { $Info.Publisher } else { '(not verified)' }
        Enabled    = $Info.Enabled
        Resource   = $Resource
        Permission = $Permission
        Kind       = $Kind
        Granted    = if ($Granted) { ([datetime]$Granted).ToString('yyyy-MM-dd') } else { '' }
        Why        = $Reason
    })
}

# ---------- 1. Application permissions ----------

Write-Host 'Checking application permissions...' -ForegroundColor Cyan
foreach ($resAppId in $Resources.Keys) {
    $resName = $Resources[$resAppId]
    $res = @(Get-MgServicePrincipal -Filter "appId eq '$resAppId'" -Property 'id,appRoles')
    if (-not $res) {
        $Skipped.Add("$resName (not in this tenant)")
        continue
    }
    $res = $res[0]
    $roleName = @{}
    foreach ($r in $res.AppRoles) { $roleName[[string]$r.Id] = $r.Value }

    $assignments = @(Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $res.Id -All)
    foreach ($a in $assignments) {
        if ($a.PrincipalType -and $a.PrincipalType -ne 'ServicePrincipal') { continue }
        $perm = $roleName[[string]$a.AppRoleId]
        if (-not $perm) { continue }
        $tier = if ($perm -in $Tier0[$resName]) { 0 } elseif ($perm -in $Tier1[$resName]) { 1 } else { -1 }
        if ($tier -lt 0) { continue }

        $info = Get-SpInfo $a.PrincipalId
        if ($info.Owner -eq 'Microsoft') {
            if (-not $IncludeMicrosoftApps) { continue }
            $sev = 'INFO'
        } elseif ($tier -eq 0) {
            $sev = if ($info.Owner -eq 'Other tenant' -and -not $info.Publisher) { 'CRITICAL' } else { 'HIGH' }
        } else {
            $sev = 'REVIEW'
        }
        Add-Finding $sev $a.PrincipalDisplayName $info $resName $perm "Tier $tier permission" $a.CreatedDateTime (Get-Why $perm $tier)
    }
}

# ---------- 2. Directory roles held by apps ----------

Write-Host 'Checking directory roles held by apps...' -ForegroundColor Cyan
$roles = @(Get-MgDirectoryRole -All)
foreach ($role in $roles) {
    $members = @(Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id -All)
    foreach ($mem in $members) {
        if ($mem.AdditionalProperties['@odata.type'] -ne '#microsoft.graph.servicePrincipal') { continue }
        $info = Get-SpInfo $mem.Id
        $name = $mem.AdditionalProperties['displayName']
        if ($info.Owner -eq 'Microsoft') {
            if (-not $IncludeMicrosoftApps) { continue }
            $sev = 'INFO'
        } else {
            $sev = if ($role.DisplayName -in $TopRoles) { 'CRITICAL' } else { 'HIGH' }
        }
        Add-Finding $sev $name $info 'Entra ID' $role.DisplayName 'Directory role' $null "The app holds the $($role.DisplayName) role in full, without any signed-in user."
    }
}

# ---------- Output ----------

$order = @{ CRITICAL = 0; HIGH = 1; REVIEW = 2; INFO = 3 }
$sorted = @($Findings | Sort-Object @{ e = { $order[$_.Severity] } }, App, Resource, Permission)
$csv = Save-Csv $sorted 'app-permissions.csv'

$apps = @($sorted | Select-Object -ExpandProperty App -Unique)
Write-Host ''
Write-Host '==== App permission sweep ====' -ForegroundColor Cyan
Write-Host ("Apps with risky permissions : {0}" -f $apps.Count)
foreach ($s in 'CRITICAL', 'HIGH', 'REVIEW') {
    $n = @($sorted | Where-Object Severity -eq $s).Count
    $colour = switch ($s) { 'CRITICAL' { 'Red' } 'HIGH' { 'Yellow' } default { 'Gray' } }
    Write-Host ("{0,-28}: {1}" -f "$s findings", $n) -ForegroundColor $colour
}
if ($Skipped.Count) { Write-Host ("Not checked                 : {0}" -f ($Skipped -join ', ')) -ForegroundColor DarkGray }
if (-not $IncludeMicrosoftApps) { Write-Host 'Microsoft first-party apps are left out (add -IncludeMicrosoftApps to list them).' -ForegroundColor DarkGray }

$top = @($sorted | Where-Object { $_.Severity -in 'CRITICAL', 'HIGH' })
if ($top.Count) {
    Write-Host ''
    $top | Select-Object Severity, App, Owner, Permission, Granted | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
}

Write-Host ''
Write-Host 'For each app: who owns it, is it still used, and does it need that scope?' -ForegroundColor Cyan
Write-Host "Results: $csv"
