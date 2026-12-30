#requires -Version 5.1
<#
.SYNOPSIS
Collect a local Windows OS patch observation for offline review and signing.
.DESCRIPTION
Run on the enrolled Windows computer. Confirm the exported template belongs to
this asset and project. Check the MSRC product ID, architecture and edition
before using -ConfirmAssetMapping. If the inventory uses a generic product
with platform msrc:<ID>, provide the exact official MSRC product label with
-MsrcProductName. Prefer an exact product label in inventory.

Only Windows 10, 11 and Server 2016/2019/2022/2025 are supported here. No
other computers are queried. No password, private key or outgoing transport
is used. Redirect the JSON output to a private UTF-8 file for the offline
signer. Windows PowerShell 5.1's default redirection can produce UTF-16.
Use PowerShell 7 or explicitly write UTF-8 without a BOM.

The local CBS hotfix provider reports only a subset of packages. A missing KB
does not prove exposure. The installed build is CurrentBuildNumber plus UBR.
An active build requires independent boot-time evidence, matching current
OS build and no pending restart. Unsupported or ambiguous runtime evidence
leaves active empty. This script does not certify hotpatch activation.

References
https://learn.microsoft.com/windows/win32/cimwin32prov/win32-quickfixengineering
https://learn.microsoft.com/windows/win32/api/wuapi/nn-wuapi-isysteminformation
https://learn.microsoft.com/intune/intune-service/apps/apps-win32-deploy-update-package
.EXAMPLE
.\collect_windows_patch.ps1 -TemplatePath C:\Evidence\asset.json -ExpectedComputerName PC01 -ConfirmAssetMapping
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TemplatePath,
    [Parameter(Mandatory)][string]$ExpectedComputerName,
    [string]$MsrcProductName = '',
    [switch]$ConfirmAssetMapping
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-InventoryLabel([string]$Value) {
    return ($Value.Trim().ToLowerInvariant() -replace '\s+', '_')
}

function Assert-WindowsScope($Mapping, $OperatingSystem, $Registry, [string]$Architecture) {
    $product = ConvertTo-InventoryLabel $Mapping.product
    $platform = ConvertTo-InventoryLabel $Mapping.platform
    $label = ConvertTo-InventoryLabel $MsrcProductName
    if (-not $label) { $label = $product }
    if ($Mapping.vendor -ne 'microsoft' -or $Mapping.package) {
        throw 'Use a Microsoft OS asset without a component package.'
    }
    if ($OperatingSystem.Caption -notmatch '\bWindows (Server (?:2016|2019|2022|2025)|10|11)\b') {
        throw 'Unsupported Windows product.'
    }
    $family = ConvertTo-InventoryLabel ('Windows ' + $Matches[1])
    if ($product -ne $label -and $product -ne $family) {
        throw 'The asset product conflicts with the stated Microsoft release.'
    }
    if ($family.StartsWith('windows_server_')) {
        $actual = $family
        if ($Registry.InstallationType -eq 'Server Core') {
            $actual += '_(server_core_installation)'
        } elseif ($Registry.InstallationType -ne 'Server') {
            throw 'Unsupported server edition.'
        }
        if ($Architecture -ne 'x64' -or $label -ne $actual -or $OperatingSystem.ProductType -eq 1) {
            throw 'Check the server edition, architecture and installation mode.'
        }
    } else {
        $release = ConvertTo-InventoryLabel $Registry.DisplayVersion
        if ($release -notmatch '^[0-9]{2}h[12]$' -or $OperatingSystem.ProductType -ne 1) {
            throw 'Unsupported desktop release or OS type.'
        }
        $actual = $family + '_version_' + $release + '_for_' + $Architecture + '-based_systems'
        if ($label -ne $actual) {
            throw 'Check the Windows client release, MSRC label and architecture.'
        }
    }
    if ($platform -match '^msrc:([0-9]{1,12})$') {
        # Known client examples have a stable, explicit ProductID. Other IDs
        # require an operator check of the label in the cited MSRC bulletin.
        $known = @{
            '12389' = 'windows_11_version_24h2_for_arm64-based_systems'
            '12390' = 'windows_11_version_24h2_for_x64-based_systems'
        }
        $id = $Matches[1]
        if (($known.ContainsKey($id) -and $known[$id] -ne $label) -or
            ($known.ContainsValue($label) -and $known[$id] -ne $label)) {
            throw 'The supplied MSRC product ID disagrees with the official label.'
        }
    } elseif ($product -ne $label -or $platform -notin @('', 'windows', $label, $Architecture)) {
        throw 'Expected an exact Microsoft product and compatible platform or a matching MSRC product ID.'
    }
}

function Read-InstalledWindowsBuild($Registry) {
    $build = [string]$Registry.CurrentBuildNumber
    $revision = [string]$Registry.UBR
    if ($Registry.CurrentMajorVersionNumber -ne 10 -or $Registry.CurrentMinorVersionNumber -ne 0 -or
        $build -notmatch '^[1-9][0-9]{3,6}$' -or $revision -notmatch '^(?:0|[1-9][0-9]{0,6})$') {
        throw 'Missing or unsupported Windows build.'
    }
    return "10.0.$build.$revision"
}

function Read-ActiveWindowsBuild($OperatingSystem, [string]$Installed) {
    try {
        # The system startup event contains the observed build and revision at
        # boot. Never infer activation from an installed file or a KB entry.
        $event = Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            ProviderName = 'Microsoft-Windows-Kernel-General'
            Id = 12
        } -MaxEvents 1
        $xml = New-Object System.Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.LoadXml($event.ToXml())
        $fields = @{}
        foreach ($node in $xml.Event.EventData.Data) {
            $fields.Add($node.GetAttribute('Name'), $node.InnerText)
        }
        $boot = $OperatingSystem.LastBootUpTime.ToUniversalTime()
        $start = [DateTimeOffset]::Parse($fields['StartTime'], [Globalization.CultureInfo]::InvariantCulture)
        if ([Math]::Abs(($start.UtcDateTime - $boot).TotalSeconds) -gt 15 -or
            [Math]::Abs(($event.TimeCreated.ToUniversalTime() - $boot).TotalSeconds) -gt 120 -or
            $fields['BootMode'] -ne '0' -or $boot -gt [DateTime]::UtcNow) { return '' }
        $running = @($fields['MajorVersion'], $fields['MinorVersion'], $fields['BuildVersion'],
                     $fields['QfeVersion']) -join '.'
        if ($running -ne $Installed -or $OperatingSystem.Version -ne $Installed.Substring(0, $Installed.LastIndexOf('.'))) {
            return ''
        }
        $updates = New-Object -ComObject Microsoft.Update.SystemInfo
        if ($updates.RebootRequired -ne $false) { return '' }
        foreach ($key in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        )) {
            if (Test-Path -LiteralPath $key -ErrorAction Stop) { return '' }
        }
        $session = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        if ($session.GetValue('PendingFileRenameOperations') -or $session.GetValue('PendingFileRenameOperations2')) {
            return ''
        }
        return $running
    } catch {
        return ''
    }
}

if (-not $ConfirmAssetMapping -or [Environment]::MachineName -ne $ExpectedComputerName) {
    throw 'Confirm this computer, organization, project and MSRC product mapping before collecting.'
}
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    throw 'Use the native 64-bit PowerShell process.'
}
if ($TemplatePath -notmatch '^[A-Za-z]:[\\/]') { throw 'Use an absolute local drive path.' }
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($TemplatePath))
if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Use a local fixed drive.' }
$file = Get-Item -LiteralPath $TemplatePath
if ($file.PSIsContainer -or $file.Length -gt 65536) { throw 'Expected a small template file.' }
$inputData = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
if ($inputData.schema -ne 1 -or $inputData.sequence -lt 1 -or
    $inputData.key_id -cnotmatch '^[a-f0-9]{64}$' -or $inputData.snapshot -cnotmatch '^[a-f0-9]{64}$' -or
    $inputData.installed -or $inputData.active -or $inputData.collected -or $inputData.kbs) {
    throw 'Use a new, unpopulated observation template from Nightwatch.'
}
foreach ($key in @('organization', 'project', 'asset')) {
    if ([Guid]::ParseExact($inputData.$key, 'D') -eq [Guid]::Empty) { throw 'Invalid scope identifier.' }
}
$versionPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$version = Get-ItemProperty -LiteralPath $versionPath
$installed = Read-InstalledWindowsBuild $version
$os = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption, Version, ProductType, LastBootUpTime
$processors = @(Get-CimInstance -ClassName Win32_Processor -Property Architecture |
    Select-Object -ExpandProperty Architecture -Unique)
if ($processors.Count -ne 1) { throw 'Unknown or mixed architecture.' }
$arch = switch ($processors[0]) {
    0 { 'x86' }
    9 { 'x64' }
    12 { 'arm64' }
    default { throw 'Unsupported processor architecture.' }
}
Assert-WindowsScope $inputData.mapping $os $version $arch
$kbs = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Property HotFixID |
    ForEach-Object {
        if ($_.HotFixID -match '^KB[0-9]{6,8}$') { $_.HotFixID.ToUpperInvariant() }
    } | Sort-Object -Unique)
if ($kbs.Count -gt 1000) { throw 'Hotfix list exceeds the collector limit. Review the asset scope.' }
$active = Read-ActiveWindowsBuild $os $installed
if ($installed -ne (Read-InstalledWindowsBuild (Get-ItemProperty -LiteralPath $versionPath))) {
    throw 'Windows servicing changed during collection. Repeat after it has finished.'
}
[ordered]@{
    schema = 1
    organization = $inputData.organization
    project = $inputData.project
    asset = $inputData.asset
    snapshot = $inputData.snapshot
    key_id = $inputData.key_id
    sequence = $inputData.sequence
    installed = $installed
    active = $active
    collected = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    kbs = $kbs
} | ConvertTo-Json -Compress -Depth 3
