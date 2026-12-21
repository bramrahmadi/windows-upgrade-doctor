#requires -Version 5.1
<#
.SYNOPSIS
  Diagnoses and repairs Windows feature-upgrade failures (for example 23H2 -> 25H2).

.DESCRIPTION
  Runs a battery of read-only checks: disk space, disk health, pending reboots,
  Windows Update services, antivirus, BitLocker, hardware readiness (TPM/Secure
  Boot/RAM), system partitions, upgrade-blocking policies, known problematic
  software, USB devices, upgrade leftovers and the actual setup logs
  (setuperr.log / setupact.log) with a knowledge base of common error codes.

  By default nothing is changed. With -Fix, it applies the suggested fixes,
  limited to the risk level given by -MaxRisk:
    Safe      frees space, resets update services/components, SFC, DISM,
              chkdsk scan, restore point.
    Moderate  schedules chkdsk /f, clears stuck pending-reboot flags, removes
              upgrade-blocking policies, component cleanup, suspends BitLocker.
    Risky     uninstalls detected blocking software, quarantines suspect OEM
              drivers, retries the upgrade with the installer you point at.

  The log analysis also works on non-Windows machines (PowerShell 6+), so logs
  copied from the failing machine can be analyzed anywhere:
    pwsh ./Repair-WindowsUpgrade.ps1 -LogPath ./Panther -LogOnly

.PARAMETER Fix
  Apply the suggested fixes. Without this switch the script only reports.

.PARAMETER MaxRisk
  Highest fix risk level allowed when -Fix is used. Default: Safe.

.PARAMETER Yes
  Do not ask for confirmation before Moderate/Risky fixes. Required for
  unattended runs; Risky fixes still require the matching -MaxRisk Risky.

.PARAMETER LogPath
  A setup log file, or a folder containing setup logs (setuperr.log,
  setupact.log, MigLog.xml ...). Default: the Panther folders on this machine.

.PARAMETER LogOnly
  Only analyze setup logs; skip every other check. Works on any OS.

.PARAMETER SkipSlowChecks
  Skip component-store scan and SFC verify (minutes on a real machine).

.PARAMETER OutputDir
  Where the report, JSON findings and transcript are written. Default:
  Desktop\WindowsUpgradeReport on Windows, ~/WindowsUpgradeReport elsewhere.

.PARAMETER SetupPath
  Path to setup.exe (the 25H2 installer) for the Risky retry fix.

.PARAMETER LogTailLines
  How many lines of each log to analyze from the end. Default: 4000.

.EXAMPLE
  .\Repair-WindowsUpgrade.ps1

.EXAMPLE
  .\Repair-WindowsUpgrade.ps1 -Fix -MaxRisk Safe -Yes

.EXAMPLE
  .\Repair-WindowsUpgrade.ps1 -Fix -MaxRisk Moderate

.EXAMPLE
  .\Repair-WindowsUpgrade.ps1 -LogPath 'C:\$WINDOWS.~BT\Sources\Panther' -LogOnly
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Fix,
    [ValidateSet('Safe', 'Moderate', 'Risky')]
    [string]$MaxRisk = 'Safe',
    [switch]$Yes,
    [string]$LogPath,
    [switch]$LogOnly,
    [switch]$SkipSlowChecks,
    [string]$OutputDir,
    [string]$SetupPath,
    [int]$LogTailLines = 4000
)

$ErrorActionPreference = 'Continue'

#region State

$script:OnWindows = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
$script:Findings = @()
$script:FindingIds = @{}
$script:ObservedCodes = @{}
$script:ObservedSubCodes = @{}
$script:DriverHits = @{}
$script:AvLogMentions = @{}
$script:DetectedBlockers = @()
$script:SetupRunning = $false
$script:SetupLogsAnalyzed = @()
$script:FixResults = @()
$script:AssumeYes = [bool]$Yes
$script:IsAdmin = $false

#endregion State

#region Knowledge base: error codes

# Cause / next step / suggested fixes per setup error code. Severity drives how
# loudly the finding is reported.
$script:ErrorCodeKb = @{
    '0xC1900101' = @{
        Severity  = 'Critical'
        Cause     = 'Setup failed and rolled back during a driver, device or migration phase. The 0x... subcode after the dash tells which phase.'
        NextSteps = 'Read the subcode line, update or remove the driver it points at, disconnect USB devices/printers, uninstall third-party antivirus, update BIOS, then retry. If codes keep changing, test RAM (mdsched) and disable XMP/overclocking.'
        FixIds    = @('UninstallBlockingSoftware', 'QuarantineProblemDriver', 'CleanupSpace')
    }
    '0x80070070' = @{
        Severity  = 'Critical'
        Cause     = 'Not enough disk space to stage the upgrade.'
        NextSteps = 'Free at least 20-25 GB on C: (upgrade caches, Windows Update downloads, temp files), or extend the volume.'
        FixIds    = @('CleanupSpace')
    }
    '0x80070005' = @{
        Severity  = 'Critical'
        Cause     = 'Access denied during setup. Very often caused by third-party antivirus or a permissions problem in the component store.'
        NextSteps = 'Temporarily remove third-party antivirus, then run SFC and DISM restore-health.'
        FixIds    = @('UninstallBlockingSoftware', 'SfcScan', 'DismRestoreHealth')
    }
    '0x80073712' = @{
        Severity  = 'Critical'
        Cause     = 'The component store is corrupted (missing or damaged component files).'
        NextSteps = 'Run SFC and DISM restore-health, reboot, then retry.'
        FixIds    = @('SfcScan', 'DismRestoreHealth')
    }
    '0x800F0922' = @{
        Severity  = 'Critical'
        Cause     = 'Often .NET Framework registration failure, a too-small EFI/system reserved partition, or a VPN/security filter driver. Also seen when the update cannot reach Windows Update (dynamic update) - retrying with /DynamicUpdate Disable often helps.'
        NextSteps = 'Check the EFI system partition size/free space, uninstall VPN clients, run SFC + DISM, retry the upgrade with dynamic updates disabled.'
        FixIds    = @('SfcScan', 'DismRestoreHealth', 'CleanupSpace')
    }
    '0x800F081F' = @{
        Severity  = 'Critical'
        Cause     = 'DISM could not find the source files needed to repair the component store.'
        NextSteps = 'Run DISM restore-health with the 25H2 ISO as source (mount the ISO and pass /Source:...), then retry.'
        FixIds    = @('DismRestoreHealth')
    }
    '0x800F0831' = @{
        Severity  = 'Critical'
        Cause     = 'A Windows Update package in the component store is corrupted.'
        NextSteps = 'Run DISM restore-health and SFC; if it persists, a repair upgrade with the ISO is the reliable fix.'
        FixIds    = @('SfcScan', 'DismRestoreHealth')
    }
    '0xC1900208' = @{
        Severity  = 'Critical'
        Cause     = 'Setup found an incompatible application that must be removed.'
        NextSteps = 'The blocking app is named in setupact.log / the setup dialog. Uninstall it, then retry.'
        FixIds    = @('UninstallBlockingSoftware')
    }
    '0xC1900209' = @{
        Severity  = 'Critical'
        Cause     = 'Setup found incompatible software (often antivirus or an old driver package).'
        NextSteps = 'Uninstall or update the named software, reboot, retry.'
        FixIds    = @('UninstallBlockingSoftware')
    }
    '0xC1900200' = @{
        Severity  = 'Critical'
        Cause     = 'The machine does not meet the hardware requirements for the target build (TPM 2.0, Secure Boot capable, RAM, CPU, disk).'
        NextSteps = 'Enable TPM 2.0 and UEFI/Secure Boot in BIOS, check RAM/disk, verify the CPU is on the supported list for 24H2/25H2.'
        FixIds    = @()
    }
    '0xC1900204' = @{
        Severity  = 'Warning'
        Cause     = 'No migration choice was selected - setup was told not to keep files/apps, or the choice is unsupported.'
        NextSteps = 'Start setup again and choose "Keep personal files and apps".'
        FixIds    = @()
    }
    '0xC1900201' = @{
        Severity  = 'Critical'
        Cause     = 'Setup could not reserve enough space for the upgrade.'
        NextSteps = 'Free space on C: (and check the EFI/system partition), then retry.'
        FixIds    = @('CleanupSpace')
    }
    '0x80240017' = @{
        Severity  = 'Warning'
        Cause     = 'Windows Update error, usually a prerequisite or update agent problem.'
        NextSteps = 'Reset the Windows Update components and services, reboot, retry.'
        FixIds    = @('ResetWuServices', 'ResetWuComponents')
    }
    '0x8007000D' = @{
        Severity  = 'Critical'
        Cause     = 'A file in the upgrade payload or ISO is corrupted / unreadable.'
        NextSteps = 'Re-download the ISO, verify its hash, and run chkdsk on the drive.'
        FixIds    = @('ChkdskScan')
    }
    '0x8007025D' = @{
        Severity  = 'Critical'
        Cause     = 'The installation source is corrupted, or memory is faulty during copying.'
        NextSteps = 'Re-copy the ISO/installer, verify its hash, and test RAM if it repeats.'
        FixIds    = @()
    }
    '0x80070570' = @{
        Severity  = 'Critical'
        Cause     = 'File or directory is corrupted and unreadable - a failing disk or bad RAM can cause this.'
        NextSteps = 'Run chkdsk, check disk SMART, test RAM, re-copy the installer.'
        FixIds    = @('ChkdskScan')
    }
    '0x8007001F' = @{
        Severity  = 'Warning'
        Cause     = 'A device attached to the system is malfunctioning (often USB or a driver).'
        NextSteps = 'Disconnect all USB devices except keyboard/mouse, update the offending driver, retry.'
        FixIds    = @()
    }
    '0x8007002C' = @{
        Severity  = 'Critical'
        Cause     = 'Failure during the migration phase - commonly disk space or a driver/migration plugin.'
        NextSteps = 'Free space, remove third-party antivirus, update drivers, retry.'
        FixIds    = @('CleanupSpace', 'UninstallBlockingSoftware')
    }
    '0x80004005' = @{
        Severity  = 'Warning'
        Cause     = 'Generic failure. With upgrades it usually means a driver, antivirus, or a bad ISO.'
        NextSteps = 'Check setuperr.log for the operation that failed, remove AV, re-download the ISO.'
        FixIds    = @()
    }
    '0x80096004' = @{
        Severity  = 'Critical'
        Cause     = 'Signature verification of setup files failed - corrupted or tampered media.'
        NextSteps = 'Use a freshly downloaded official ISO.'
        FixIds    = @()
    }
    '0x80073D02' = @{
        Severity  = 'Warning'
        Cause     = 'One or more apps were being updated when setup tried to migrate them.'
        NextSteps = 'Finish pending Store app updates, reboot, retry.'
        FixIds    = @()
    }
    '0x80070490' = @{
        Severity  = 'Warning'
        Cause     = 'Element not found - a component or driver entry referenced during migration is missing.'
        NextSteps = 'Run SFC + DISM, remove recently uninstalled drivers/software leftovers, retry.'
        FixIds    = @('SfcScan', 'DismRestoreHealth')
    }
    '0x80070003' = @{
        Severity  = 'Warning'
        Cause     = 'Path not found - usually leftovers of pending operations from an earlier aborted update.'
        NextSteps = 'Reboot twice, clear pending update operations, reset Windows Update, retry.'
        FixIds    = @('ClearPendingReboot', 'ResetWuServices')
    }
    '0xC000000F' = @{
        Severity  = 'Critical'
        Cause     = 'Boot configuration error - the boot manager could not find the boot entry.'
        NextSteps = 'Repair the BCD (bootrec) from recovery media; make sure the disk holding the boot files is healthy.'
        FixIds    = @()
    }
    '0xE0000100' = @{
        Severity  = 'Warning'
        Cause     = 'Generic SETUP error - the specific failing operation is in the log lines around it.'
        NextSteps = 'Look at the last Error lines in setupact.log/setuperr.log for the actual operation.'
        FixIds    = @()
    }
}

# The 0xNNNNN subcode that follows 0xC1900101 identifies the failing phase.
$script:SubCodeKb = @{
    '0x2000C' = @{ Phase = 'SAFE_OS / disk'; Hint = 'Disk, storage driver or system partition problem.' }
    '0x20017' = @{ Phase = 'SAFE_OS / BOOT'; Hint = 'A driver failed to load during boot. Update/remove the driver named in the log, disconnect devices.' }
    '0x3000D' = @{ Phase = 'FIRST_BOOT / MIGRATE'; Hint = 'Driver or migration plugin failed at first boot.' }
    '0x30018' = @{ Phase = 'FIRST_BOOT / device install'; Hint = 'A device driver failed during first boot. The driver is usually named in the log.' }
    '0x4000D' = @{ Phase = 'SECOND_BOOT / MIGRATE_DATA'; Hint = 'Migration failed - app, driver or user data. Check MigLog.xml.' }
    '0x40017' = @{ Phase = 'SECOND_BOOT'; Hint = 'A driver or service failed at second boot.' }
    '0x4001C' = @{ Phase = 'SECOND_BOOT / rollback'; Hint = 'Setup rolled back at second boot - driver or antivirus.' }
    '0x5000F' = @{ Phase = 'PRE_OOBE'; Hint = 'Failure before OOBE - often a driver or a device.' }
}

# Patterns in setup logs that pin a specific failure even when the error code is generic.
$script:LogPatternKb = @(
    @{ Id = 'BCD-CLONE'; Regex = '(?i)BcdCopyObjectEx|Failed clone BCD|BcdExportStore|Failed to backup BCD database'
        Severity = 'Critical'; Title = 'BCD store cannot be cloned by setup'
        Advice = 'Setup will fail at "Update Boot Code" with 0x80004005. Back up the BCD (Safe fix), then rebuild the boot files with bcdboot on the EFI partition (Risky fix). Keep the BitLocker recovery key available.'
        FixIds = @('BackupBcd', 'RepairBcd') }
    @{ Id = 'BOOT-CODE'; Regex = '(?i)Operation failed: Update Boot Code'
        Severity = 'Critical'; Title = 'Setup failed while updating the boot code'
        Advice = 'Usually a BCD problem or antivirus tampering. Back up the BCD and rebuild the boot files; also retry with third-party AV disabled.'
        FixIds = @('BackupBcd', 'RepairBcd', 'UninstallBlockingSoftware') }
    @{ Id = 'PENDING-RENAME'; Regex = '(?i)enumerating pending file rename operations'
        Severity = 'Warning'; Title = 'Pending file rename operations interfered with setup'
        Advice = 'Reboot first; if a pending operation is stuck, clear it (Moderate fix).'
        FixIds = @('ClearPendingReboot') }
)

#endregion Knowledge base: error codes

#region Console and finding helpers

function Write-Section {
    param([string]$Text)
    Write-Host ''
    Write-Host ('== ' + $Text + ' ' + ('=' * [Math]::Max(2, 60 - $Text.Length))) -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Text)
    Write-Host ('  [ OK ] ' + $Text) -ForegroundColor Green
}

function Write-Warn {
    param([string]$Text)
    Write-Host ('  [WARN] ' + $Text) -ForegroundColor Yellow
}

function Write-Crit {
    param([string]$Text)
    Write-Host ('  [CRIT] ' + $Text) -ForegroundColor Red
}

function Write-Info {
    param([string]$Text)
    Write-Host ('  [info] ' + $Text) -ForegroundColor Gray
}

function Write-Action {
    param([string]$Text)
    Write-Host ('  >> ' + $Text) -ForegroundColor Magenta
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Id,
        [ValidateSet('Critical', 'Warning', 'Info')][string]$Severity = 'Info',
        [string]$Area = '',
        [Parameter(Mandatory)][string]$Title,
        [string]$Detail = '',
        [string]$Advice = '',
        [string[]]$FixIds = @()
    )
    if ($script:FindingIds.ContainsKey($Id)) { return }
    $script:FindingIds[$Id] = $true
    $finding = [pscustomobject]@{
        Id       = $Id
        Severity = $Severity
        Area     = $Area
        Title    = $Title
        Detail   = $Detail
        Advice   = $Advice
        FixIds   = @($FixIds)
    }
    $script:Findings += $finding
    switch ($Severity) {
        'Critical' { Write-Crit $Title }
        'Warning' { Write-Warn $Title }
        default { Write-Info $Title }
    }
    if ($Detail) { Write-Host ('         ' + $Detail) -ForegroundColor DarkGray }
    if ($Advice) { Write-Host ('         -> ' + $Advice) -ForegroundColor DarkGray }
}

function Add-ObservedCode {
    param([string]$Code, [string]$Source, [int]$Count = 1, [string]$Sample = '')
    if (-not $script:ObservedCodes.ContainsKey($Code)) {
        $script:ObservedCodes[$Code] = @{ Count = 0; Sources = @(); Sample = '' }
    }
    $entry = $script:ObservedCodes[$Code]
    $entry['Count'] = $entry['Count'] + $Count
    if ($entry['Sources'] -notcontains $Source) { $entry['Sources'] += $Source }
    if (-not $entry['Sample'] -and $Sample) { $entry['Sample'] = $Sample }
}

function Add-ObservedSubCode {
    param([string]$Code, [string]$Source, [string]$Sample = '')
    if (-not $script:ObservedSubCodes.ContainsKey($Code)) {
        $script:ObservedSubCodes[$Code] = @{ Count = 0; Sources = @(); Sample = '' }
    }
    $entry = $script:ObservedSubCodes[$Code]
    $entry['Count'] = $entry['Count'] + 1
    if ($entry['Sources'] -notcontains $Source) { $entry['Sources'] += $Source }
    if (-not $entry['Sample'] -and $Sample) { $entry['Sample'] = $Sample }
}

function Add-CodeFindings {
    foreach ($code in ($script:ObservedCodes.Keys | Sort-Object)) {
        $info = $script:ObservedCodes[$code]
        $kb = $script:ErrorCodeKb[$code]
        $sources = ($info['Sources'] -join ', ')
        if ($kb) {
            $detail = $kb.Cause + ' Seen in: ' + $sources + '.'
            if ($info['Sample']) { $detail += ' Last line: ' + $info['Sample'] }
            Add-Finding -Id ('CODE-' + $code) -Severity $kb.Severity -Area 'Error codes' `
                -Title ('{0}  (x{1})' -f $code, $info['Count']) `
                -Detail $detail -Advice $kb.NextSteps -FixIds $kb.FixIds
        }
        elseif ($code -match '^0x[89ACDE]') {
            Add-Finding -Id ('CODE-' + $code) -Severity 'Info' -Area 'Error codes' `
                -Title ('{0}  (x{1})' -f $code, $info['Count']) `
                -Detail ('Unrecognized code. Seen in: ' + $sources + '.') `
                -Advice 'Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.'
        }
    }
    foreach ($sub in ($script:ObservedSubCodes.Keys | Sort-Object)) {
        $info = $script:ObservedSubCodes[$sub]
        $kb = $script:SubCodeKb[$sub]
        if ($kb) {
            Add-Finding -Id ('SUB-' + $sub) -Severity 'Warning' -Area 'Error codes' `
                -Title ('0xC1900101 subcode {0}: {1}' -f $sub, $kb.Phase) `
                -Detail ($kb.Hint + ' Seen in: ' + ($info['Sources'] -join ', ') + '.')
        }
        else {
            Add-Finding -Id ('SUB-' + $sub) -Severity 'Info' -Area 'Error codes' `
                -Title ('0xC1900101 subcode ' + $sub) `
                -Detail 'Unrecognized phase subcode; the surrounding log lines name the failing operation.'
        }
    }
}

#endregion Console and finding helpers

#region Generic helpers

function Test-Admin {
    if (-not $script:OnWindows) { return $false }
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Read-HostSafe {
    param([string]$Prompt)
    try { return (Read-Host $Prompt) }
    catch { return '' }
}

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    return ('{0:N0} KB' -f ($Bytes / 1KB))
}

function Get-DirSize {
    param([string]$Path)
    $total = [double]0
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($Path)
    while ($queue.Count -gt 0) {
        $dir = [string]$queue.Dequeue()
        try { $items = Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue } catch { continue }
        foreach ($item in $items) {
            # never follow junctions/symlinks: Windows.old is full of looping ones
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($item.PSIsContainer) { $queue.Enqueue($item.FullName) }
            else { $total += $item.Length }
        }
    }
    return $total
}

function Backup-RegistryKey {
    param([string]$Key, [string]$File)
    try {
        & reg.exe export $Key $File /y 2>&1 | Out-Null
        return ($LASTEXITCODE -eq 0)
    }
    catch { return $false }
}

function Invoke-Safe {
    param([string]$Name, [scriptblock]$Block)
    Write-Host ('  ... ' + $Name) -ForegroundColor DarkGray
    try { & $Block }
    catch {
        Add-Finding -Id ('CHECKFAIL-' + $Name) -Severity 'Info' -Area 'Troubleshooter' `
            -Title ('Check "' + $Name + '" could not complete') `
            -Detail $_.Exception.Message
    }
}

#endregion Generic helpers

#region Checks

function Check-SystemInfo {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $cv = Get-ItemProperty -Path $key -ErrorAction Stop
    $build = $cv.CurrentBuild
    $ubr = $cv.UBR
    $display = $cv.DisplayVersion
    $product = $cv.ProductName
    $edition = $cv.EditionID
    $arch = $env:PROCESSOR_ARCHITECTURE
    Add-Finding -Id 'SYS-INFO' -Severity 'Info' -Area 'System' `
        -Title ('Windows {0} - build {1}.{2} - {3} - {4}' -f $display, $build, $ubr, $edition, $arch) `
        -Detail $product
    if ($display -eq '25H2') {
        Add-Finding -Id 'SYS-ALREADY' -Severity 'Info' -Area 'System' -Title 'This machine already reports version 25H2.'
    }
}

function Check-DiskSpace {
    $free = $null
    $size = $null
    try {
        $vol = Get-Volume -DriveLetter C -ErrorAction Stop
        $free = [double]$vol.SizeRemaining
        $size = [double]$vol.Size
    }
    catch {
        try {
            $drive = Get-PSDrive -Name C -ErrorAction Stop
            $free = [double]$drive.Free
            $size = [double]($drive.Used + $drive.Free)
        }
        catch { return }
    }
    $freeGb = [math]::Round($free / 1GB, 1)
    $detail = ('Free {0} of {1}.' -f (Format-Size $free), (Format-Size $size))
    if ($freeGb -lt 10) {
        Add-Finding -Id 'DISK-SPACE' -Severity 'Critical' -Area 'Disk space' `
            -Title ('Only {0} GB free on C:' -f $freeGb) `
            -Detail $detail -Advice 'The upgrade needs roughly 20-25 GB free. Free space before retrying.' `
            -FixIds @('CleanupSpace')
    }
    elseif ($freeGb -lt 20) {
        Add-Finding -Id 'DISK-SPACE' -Severity 'Warning' -Area 'Disk space' `
            -Title ('Low disk space: {0} GB free on C:' -f $freeGb) `
            -Detail $detail -Advice 'Recommended free space for the upgrade is 20 GB or more.' `
            -FixIds @('CleanupSpace')
    }
    else {
        Add-Finding -Id 'DISK-SPACE-OK' -Severity 'Info' -Area 'Disk space' `
            -Title ('Disk space OK: {0} GB free on C:' -f $freeGb) -Detail $detail
    }
}

function Check-DiskHealth {
    $issues = @()
    try {
        $vol = Get-Volume -DriveLetter C -ErrorAction Stop
        if ($vol.HealthStatus -and $vol.HealthStatus -ne 'Healthy') {
            $issues += ('Volume C: health status: ' + $vol.HealthStatus)
        }
    }
    catch { }
    try {
        foreach ($disk in (Get-PhysicalDisk -ErrorAction Stop)) {
            if ($disk.HealthStatus -and $disk.HealthStatus -ne 'Healthy') {
                $issues += ('Physical disk "' + $disk.FriendlyName + '" health: ' + $disk.HealthStatus)
            }
            try {
                $rel = Get-StorageReliabilityCounter -PhysicalDisk $disk -ErrorAction Stop
                if ($null -ne $rel.Wear -and $rel.Wear -ge 90) {
                    $issues += ('Disk "' + $disk.FriendlyName + '" wear: ' + $rel.Wear + '%')
                }
                if ($null -ne $rel.ReadErrorsUncorrected -and $rel.ReadErrorsUncorrected -gt 0) {
                    $issues += ('Disk "' + $disk.FriendlyName + '" uncorrected read errors: ' + $rel.ReadErrorsUncorrected)
                }
            }
            catch { }
        }
    }
    catch { }
    if ($issues.Count -gt 0) {
        Add-Finding -Id 'DISK-HEALTH' -Severity 'Critical' -Area 'Disk health' `
            -Title 'Possible disk problems detected' `
            -Detail ($issues -join '; ') `
            -Advice 'Back up your data first. Run chkdsk and check SMART before retrying the upgrade.' `
            -FixIds @('ChkdskScan')
    }
    else {
        Add-Finding -Id 'DISK-HEALTH-OK' -Severity 'Info' -Area 'Disk health' -Title 'Disk and volume health look OK.'
    }
}

function Check-PendingReboot {
    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $pending += 'Component Based Servicing: RebootPending'
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $pending += 'Windows Update: RebootRequired'
    }
    $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if ($sm -and $sm.PendingFileRenameOperations) { $pending += 'Pending file rename operations' }
    $upd = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Updates' -Name UpdateExeVolatile -ErrorAction SilentlyContinue
    if ($upd -and $upd.UpdateExeVolatile -and $upd.UpdateExeVolatile -ne 0) { $pending += 'UpdateExeVolatile = ' + $upd.UpdateExeVolatile }
    if ($pending.Count -gt 0) {
        Add-Finding -Id 'PENDING-REBOOT' -Severity 'Warning' -Area 'Pending reboot' `
            -Title 'A reboot is pending' `
            -Detail ($pending -join '; ') `
            -Advice 'Reboot first and re-check. Only clear these flags if a reboot does not clear them (stuck state).' `
            -FixIds @('ClearPendingReboot')
    }
    else {
        Add-Finding -Id 'PENDING-REBOOT-OK' -Severity 'Info' -Area 'Pending reboot' -Title 'No pending reboot detected.'
    }
}

function Check-UpdateServices {
    $needed = @('wuauserv', 'bits', 'cryptsvc', 'msiserver', 'trustedinstaller', 'appidsvc', 'dosvc', 'usosvc', 'WaaSMedicSvc')
    $bad = @()
    foreach ($name in $needed) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        if ($svc.StartType -eq 'Disabled') { $bad += ($name + ' is Disabled') }
        elseif (($name -in @('wuauserv', 'bits', 'cryptsvc')) -and $svc.Status -ne 'Running') {
            $bad += ($name + ' is ' + $svc.Status)
        }
    }
    if ($bad.Count -gt 0) {
        Add-Finding -Id 'WU-SERVICES' -Severity 'Warning' -Area 'Windows Update' `
            -Title 'Windows Update services are not in a normal state' `
            -Detail ($bad -join '; ') `
            -Advice 'Reset the services to their default startup type and restart them.' `
            -FixIds @('ResetWuServices')
    }
    else {
        Add-Finding -Id 'WU-SERVICES-OK' -Severity 'Info' -Area 'Windows Update' -Title 'Windows Update services look OK.'
    }
}

function Check-Antivirus {
    $products = @()
    try {
        $products = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
    }
    catch { }
    $thirdParty = @($products | Where-Object { $_.displayName -and $_.displayName -notmatch '(?i)windows defender' })
    if ($thirdParty.Count -gt 0) {
        $names = ($thirdParty | ForEach-Object { $_.displayName }) -join ', '
        Add-Finding -Id 'AV-THIRD-PARTY' -Severity 'Warning' -Area 'Antivirus' `
            -Title ('Third-party antivirus present: ' + $names) `
            -Detail 'Third-party AV/filter drivers are one of the most common causes of late-stage upgrade failures.' `
            -Advice 'Update it to the latest version first. If the upgrade still fails, uninstall it temporarily (Windows Defender takes over), retry, then reinstall.' `
            -FixIds @('UninstallBlockingSoftware')
    }
    else {
        Add-Finding -Id 'AV-OK' -Severity 'Info' -Area 'Antivirus' -Title 'No third-party antivirus registered (Defender only or none).'
    }
}

function Check-BitLocker {
    try {
        $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    }
    catch { return }
    if ($bl.ProtectionStatus -eq 'On') {
        $hasRecovery = @($bl.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' }).Count -gt 0
        if (-not $hasRecovery) {
            Add-Finding -Id 'BITLOCKER' -Severity 'Critical' -Area 'BitLocker' `
                -Title 'BitLocker is ON but no recovery password protector exists' `
                -Detail 'Suspending or upgrading without a recovery key risks permanent data loss.' `
                -Advice 'Back up the recovery key first (manage-bde -protectors -add ... / Backup-BitLockerKeyProtector or your Microsoft account).'
        }
        else {
            Add-Finding -Id 'BITLOCKER' -Severity 'Info' -Area 'BitLocker' `
                -Title 'BitLocker is ON (recovery password present)' `
                -Advice 'Make sure you have the recovery key saved. Suspending BitLocker for the upgrade is recommended.' `
                -FixIds @('SuspendBitlocker')
        }
    }
    else {
        Add-Finding -Id 'BITLOCKER-OFF' -Severity 'Info' -Area 'BitLocker' -Title 'BitLocker is not protecting the system drive.'
    }
}

function Check-HardwareReadiness {
    $problems = @()
    $notes = @()
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        if ($ramGb -lt 4) { $problems += ('RAM ' + $ramGb + ' GB (24H2/25H2 require 4 GB)') }
        else { $notes += ('RAM ' + $ramGb + ' GB') }
    }
    catch { }
    try {
        $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 1
        $notes += ('CPU ' + $cpu.Name.Trim())
        if ($cpu.NumberOfCores) { $notes += ($cpu.NumberOfCores.ToString() + ' cores') }
    }
    catch { }
    try {
        $tpm = Get-CimInstance -Namespace 'root/cimv2/security/microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
        if (-not $tpm) { $problems += 'TPM not found (TPM 2.0 required)' }
        elseif ($tpm.SpecVersion -notmatch '2\.0') { $problems += ('TPM ' + $tpm.SpecVersion + ' found (2.0 required)') }
        elseif (-not $tpm.IsEnabled_InitialValue) { $problems += 'TPM present but disabled in BIOS' }
        elseif (-not $tpm.IsActivated_InitialValue) { $problems += 'TPM present but not activated' }
        else { $notes += 'TPM 2.0 enabled' }
    }
    catch { $problems += 'TPM status could not be read (may be disabled in BIOS)' }
    $uefi = $false
    try { $uefi = @(Get-CimInstance -ClassName Win32_DiskPartition -ErrorAction Stop | Where-Object { $_.Type -match 'GPT' }).Count -gt 0 } catch { }
    if ($uefi) { $notes += 'UEFI/GPT boot' } else { $notes += 'Legacy BIOS/MBR boot' }
    $secureBoot = $null
    try { $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch { }
    if ($null -eq $secureBoot) { $notes += 'Secure Boot state unknown (legacy BIOS?)' }
    elseif (-not $secureBoot) { $notes += 'Secure Boot is OFF (24H2+ wants it enabled/capable)' }
    else { $notes += 'Secure Boot ON' }
    $freeSize = $null
    try { $freeSize = (Get-Volume -DriveLetter C).Size } catch { }
    if ($freeSize -and $freeSize -lt 64GB) { $problems += ('System volume smaller than 64 GB (' + (Format-Size $freeSize) + ')') }
    $detail = $notes -join '; '
    if ($problems.Count -gt 0) {
        Add-Finding -Id 'HW-READINESS' -Severity 'Critical' -Area 'Hardware' `
            -Title 'Hardware readiness problems' -Detail ($problems -join '; ') `
            -Advice 'Enable TPM 2.0, UEFI and Secure Boot in BIOS, check RAM/disk, then retry. Details: ' + $detail
    }
    else {
        Add-Finding -Id 'HW-READINESS-OK' -Severity 'Info' -Area 'Hardware' `
            -Title 'Hardware readiness looks OK' -Detail $detail `
            -Advice 'Verify the CPU is on the supported list for 24H2/25H2 if setup still refuses.'
    }
}

function Check-SystemPartitions {
    try {
        $parts = @(Get-Partition -ErrorAction Stop)
    }
    catch { return }
    $efi = @($parts | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -or ($_.Type -eq 'System' -and $_.Size -lt 1GB) })
    $recovery = @($parts | Where-Object { $_.GptType -eq '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}' })
    $efiMb = 0
    if ($efi.Count -gt 0) { $efiMb = [math]::Round((($efi | Measure-Object -Property Size -Sum).Sum) / 1MB, 0) }
    if ($efi.Count -eq 0) {
        Add-Finding -Id 'SYS-PART-EFI' -Severity 'Warning' -Area 'System partitions' `
            -Title 'No EFI system partition found' `
            -Detail 'Expected on UEFI systems; on legacy BIOS the System Reserved partition is used instead.'
    }
    elseif ($efiMb -lt 260) {
        Add-Finding -Id 'SYS-PART-EFI-SMALL' -Severity 'Warning' -Area 'System partitions' `
            -Title ('EFI system partition is only {0} MB' -f $efiMb) `
            -Detail 'A small EFI partition can run out of space during the upgrade - a known cause of 0x800F0922 and 0xC1900201.' `
            -Advice 'Free space inside the ESP or enlarge it (see "Increase the size of the EFI system partition" on learn.microsoft.com).'
    }
    else {
        Add-Finding -Id 'SYS-PART-EFI-OK' -Severity 'Info' -Area 'System partitions' -Title ('EFI system partition: {0} MB' -f $efiMb)
    }
    if ($recovery.Count -eq 0) {
        Add-Finding -Id 'SYS-PART-WINRE' -Severity 'Info' -Area 'System partitions' `
            -Title 'No recovery partition found' -Detail 'Not fatal for an upgrade, but WinRE may be inside C: instead.'
    }
    else {
        Add-Finding -Id 'SYS-PART-WINRE-OK' -Severity 'Info' -Area 'System partitions' -Title 'Recovery partition present.'
    }
}

function Get-BcdReferenceInfo {
    # Parses bcdedit /enum all output: collects existing object identifiers and
    # the GUIDs they reference (inherit, recoverysequence, resumeobject, default,
    # displayorder, toolsdisplayorder).
    param([string]$EnumText)
    $guidPattern = '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
    $identifiers = @{}
    $references = @()
    $current = $null
    foreach ($line in ($EnumText -split "`r?`n")) {
        $m = [regex]::Match($line, '^\s*identifier\s+(' + $guidPattern + ')')
        if ($m.Success) {
            $current = $m.Groups[1].Value.ToUpper()
            $identifiers[$current] = $true
            continue
        }
        $m = [regex]::Match($line, '^\s*(inherit|recoverysequence|resumeobject|default|displayorder|toolsdisplayorder)\s+(' + $guidPattern + ')')
        if ($m.Success -and $current) {
            $references += [pscustomobject]@{
                From = $current
                Name = $m.Groups[1].Value.ToLower()
                To   = $m.Groups[2].Value.ToUpper()
            }
        }
    }
    return [pscustomobject]@{ Identifiers = $identifiers; References = $references }
}

function Get-DanglingBcdReferences {
    # A GUID missing from /enum all is confirmed with /enum {guid} (exit code),
    # so we never guess from localized text.
    $enumText = (& bcdedit.exe /enum all 2>&1 | Out-String)
    $refInfo = Get-BcdReferenceInfo -EnumText $enumText
    $dangling = @()
    $seen = @{}
    foreach ($ref in $refInfo.References) {
        if ($refInfo.Identifiers.ContainsKey($ref.To)) { continue }
        $key = $ref.From + '|' + $ref.Name + '|' + $ref.To
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        & bcdedit.exe /enum $ref.To 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { $dangling += $ref }
    }
    return $dangling
}

function Check-Bcd {
    if (-not $script:IsAdmin) {
        Add-Finding -Id 'BCD-SKIP' -Severity 'Info' -Area 'Boot configuration' -Title 'BCD check needs an elevated shell - skipped.'
        return
    }
    if (-not (Get-Command bcdedit.exe -ErrorAction SilentlyContinue)) { return }
    # Exporting the store is the same read-only clone operation setup fails on,
    # so a failing export reproduces the "Update Boot Code" failure safely.
    $tmp = Join-Path $env:TEMP ('bcd-check-' + [guid]::NewGuid().ToString('N'))
    $out = & bcdedit.exe /export $tmp 2>&1 | Out-String
    $code = $LASTEXITCODE
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    if ($code -ne 0) {
        Add-Finding -Id 'BCD-EXPORT' -Severity 'Critical' -Area 'Boot configuration' `
            -Title 'BCD store cannot be cloned - the upgrade will fail at "Update Boot Code"' `
            -Detail (($out -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -First 3) -join ' ') `
            -Advice 'A stale or corrupt BCD entry blocks setup. Back up the BCD, then rebuild the boot files: bcdboot C:\Windows /s <EFI partition> /f UEFI. Keep the BitLocker recovery key available.' `
            -FixIds @('BackupBcd', 'RepairBcd')
        $dangling = @(Get-DanglingBcdReferences)
        if ($dangling.Count -gt 0) {
            $desc = (($dangling | ForEach-Object { '{0} of {1}' -f $_.Name, $_.From }) | Select-Object -Unique) -join '; '
            Add-Finding -Id 'BCD-DANGLING' -Severity 'Critical' -Area 'Boot configuration' `
                -Title ('BCD has {0} dangling reference(s) - this breaks the store clone' -f $dangling.Count) `
                -Detail $desc `
                -Advice 'These references point at BCD objects that no longer exist. Remove them (backup first) before rebuilding the store.' `
                -FixIds @('BackupBcd', 'RemoveDanglingBcdReferences')
        }
    }
    else {
        Add-Finding -Id 'BCD-OK' -Severity 'Info' -Area 'Boot configuration' -Title 'BCD store clones cleanly.'
    }
}

function Check-UpgradePolicies {
    $paths = @(
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU',
        'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    )
    $valueNames = @(
        'TargetReleaseVersion', 'TargetReleaseVersionInfo', 'DeferFeatureUpdates',
        'DeferFeatureUpdatesPeriodInDays', 'BranchReadinessLevel', 'PauseFeatureUpdatesStartTime',
        'PauseFeatureUpdatesEndTime', 'PauseUpdatesExpiryTime', 'ProductVersion', 'DisableWUfBSafeguards'
    )
    $found = @()
    foreach ($p in $paths) {
        if (-not (Test-Path $p)) { continue }
        $props = Get-ItemProperty -Path $p -ErrorAction SilentlyContinue
        foreach ($v in $valueNames) {
            $value = $props.$v
            if ($null -ne $value) { $found += ($p + ' -> ' + $v + ' = ' + $value) }
        }
    }
    if ($found.Count -gt 0) {
        Add-Finding -Id 'UPGRADE-POLICY' -Severity 'Warning' -Area 'Policies' `
            -Title 'Upgrade-blocking or pinning policies are set' `
            -Detail ($found -join '; ') `
            -Advice 'A TargetReleaseVersion pin or pause can block 25H2. Remove them (a registry backup is taken first).' `
            -FixIds @('ClearUpgradeBlockPolicies')
    }
    else {
        Add-Finding -Id 'UPGRADE-POLICY-OK' -Severity 'Info' -Area 'Policies' -Title 'No upgrade-blocking policies found.'
    }
}

function Check-KnownBlockers {
    $pattern = 'Intel\s+(Rapid Storage|Smart Sound)|Nahimic|Sonic\s+Studio|Asus\s+Framework|Bitdefender|Kaspersky|ESET|Avast|AVG\s+Anti|McAfee|Norton|Symantec|Sophos|Trend\s+Micro|ZoneAlarm|AhnLab|Citrix|VMware\s+(Workstation|Player)|VirtualBox|Sentinel|SafeNet'
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $blockerApps = @()
    foreach ($k in $keys) {
        try {
            $apps = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
            foreach ($app in $apps) {
                if ($app.DisplayName -and $app.DisplayName -match $pattern) {
                    $blockerApps += [pscustomobject]@{
                        DisplayName          = $app.DisplayName
                        Publisher            = $app.Publisher
                        UninstallString      = $app.UninstallString
                        QuietUninstallString = $app.QuietUninstallString
                    }
                }
            }
        }
        catch { }
    }
    $script:DetectedBlockers = @($blockerApps | Sort-Object DisplayName -Unique)
    if ($script:DetectedBlockers.Count -gt 0) {
        Add-Finding -Id 'KNOWN-BLOCKERS' -Severity 'Warning' -Area 'Software' `
            -Title ('Potentially upgrade-blocking software: ' + (($script:DetectedBlockers | ForEach-Object { $_.DisplayName }) -join ', ')) `
            -Detail 'This is a heuristic list of software that commonly breaks feature upgrades (AV, filter drivers, vendor utilities).' `
            -Advice 'Update each to the latest version first. Uninstall only if the upgrade keeps failing.' `
            -FixIds @('UninstallBlockingSoftware')
    }
    else {
        Add-Finding -Id 'KNOWN-BLOCKERS-OK' -Severity 'Info' -Area 'Software' -Title 'No well-known upgrade blockers found in installed software.'
    }
}

function Check-UsbDevices {
    try {
        $usb = @(Get-Disk -ErrorAction Stop | Where-Object { $_.BusType -eq 'USB' })
    }
    catch { return }
    if ($usb.Count -gt 0) {
        Add-Finding -Id 'USB-DEVICES' -Severity 'Warning' -Area 'Devices' `
            -Title ('USB storage attached: ' + (($usb | ForEach-Object { $_.FriendlyName }) -join ', ')) `
            -Detail 'Removable devices and their drivers can interfere with the upgrade.' `
            -Advice 'Disconnect USB disks, printers and dongles (keep keyboard/mouse) before retrying.'
    }
    else {
        Add-Finding -Id 'USB-DEVICES-OK' -Severity 'Info' -Area 'Devices' -Title 'No USB storage attached.'
    }
}

function Check-UpgradeLeftovers {
    $paths = @(
        ($env:SystemDrive + '\$WINDOWS.~BT'),
        ($env:SystemDrive + '\$WINDOWS.~WS'),
        ($env:SystemDrive + '\Windows.old')
    )
    $found = @()
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            $size = Get-DirSize $p
            $found += ('{0} ({1})' -f $p, (Format-Size $size))
        }
    }
    if ($found.Count -gt 0) {
        Add-Finding -Id 'UPGRADE-LEFTOVERS' -Severity 'Warning' -Area 'Disk space' `
            -Title 'Leftovers from an earlier upgrade attempt' `
            -Detail ($found -join '; ') `
            -Advice 'They waste space. They are removed by the CleanupSpace fix after the setup logs are saved. Windows.old is kept (it holds your old files).' `
            -FixIds @('CleanupSpace')
    }
    else {
        Add-Finding -Id 'UPGRADE-LEFTOVERS-OK' -Severity 'Info' -Area 'Disk space' -Title 'No upgrade leftovers found.'
    }
}

function Check-SetupProcesses {
    $procs = @(Get-Process -Name setup, setuphost, wusa -ErrorAction SilentlyContinue)
    $script:SetupRunning = $procs.Count -gt 0
    if ($script:SetupRunning) {
        Add-Finding -Id 'SETUP-RUNNING' -Severity 'Warning' -Area 'Setup' `
            -Title ('A setup/update process is running: ' + (($procs | ForEach-Object { $_.ProcessName }) -join ', ')) `
            -Detail 'Cleanup and update resets are skipped while setup runs.'
    }
}

function Check-MemoryConfig {
    try {
        $modules = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop)
    }
    catch { return }
    if ($modules.Count -eq 0) { return }
    $desc = @()
    foreach ($m in $modules) {
        $speed = $m.ConfiguredClockSpeed
        if (-not $speed) { $speed = $m.Speed }
        $desc += ('{0} GB @ {1} MT/s {2}' -f [math]::Round($m.Capacity / 1GB), $speed, $m.Manufacturer)
    }
    Add-Finding -Id 'RAM-CONFIG' -Severity 'Info' -Area 'Memory' `
        -Title ('Memory: ' + ($desc -join '; ')) `
        -Detail 'If the upgrade error code changes between attempts, memory instability is a prime suspect.' `
        -Advice 'Disable XMP/EXPO and overclocking, and run mdsched.exe (or MemTest86) once if failures keep changing codes.'
}

function Check-Bios {
    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
    }
    catch { return }
    $detail = ('{0} {1}' -f $bios.Manufacturer, $bios.SMBIOSBIOSVersion).Trim()
    $releaseDate = $null
    try { if ($bios.ReleaseDate) { $releaseDate = [datetime]$bios.ReleaseDate } } catch { }
    $old = ($releaseDate -and $releaseDate -lt (Get-Date).AddYears(-2))
    if ($old) {
        Add-Finding -Id 'BIOS' -Severity 'Info' -Area 'Firmware' `
            -Title ('BIOS/firmware: ' + $detail) `
            -Detail ('Released ' + $releaseDate.ToString('yyyy-MM-dd') + ' - more than 2 years old.') `
            -Advice 'A BIOS update from the vendor often fixes late-stage upgrade failures and TPM problems.'
    }
    else {
        Add-Finding -Id 'BIOS' -Severity 'Info' -Area 'Firmware' -Title ('BIOS/firmware: ' + $detail)
    }
}

function Check-Language {
    $culture = (Get-Culture).Name
    $ui = (Get-UICulture).Name
    $langs = @()
    if (Get-Command Get-WinUserLanguageList -ErrorAction SilentlyContinue) {
        try { $langs = @(Get-WinUserLanguageList | ForEach-Object { $_.LanguageTag }) } catch { }
    }
    $detail = ('System locale: {0}; UI language: {1}' -f $culture, $ui)
    if ($langs.Count -gt 0) { $detail += '; languages: ' + ($langs -join ', ') }
    if ($langs.Count -gt 1) {
        Add-Finding -Id 'LANG-MULTI' -Severity 'Warning' -Area 'Language' `
            -Title 'Multiple language packs installed' -Detail $detail `
            -Advice 'The upgrade media must match the installed language. Extra language packs can break an upgrade - remove them if it keeps failing.'
    }
    else {
        Add-Finding -Id 'LANG' -Severity 'Info' -Area 'Language' -Title 'Language configuration' -Detail $detail
    }
}

function Check-UpdateHistory {
    $since = (Get-Date).AddDays(-120)
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Level = 2; StartTime = $since } -MaxEvents 25 -ErrorAction Stop)
        foreach ($ev in $events) {
            foreach ($m in [regex]::Matches($ev.Message, '0[xX][0-9A-Fa-f]{8}')) {
                Add-ObservedCode -Code ('0x' + $m.Value.Substring(2).ToUpper()) -Source ('WindowsUpdateClient ' + $ev.TimeCreated.ToString('yyyy-MM-dd')) -Sample ($ev.Message -split "`r?`n" | Select-Object -First 1)
            }
        }
    }
    catch { }
    try {
        $setupEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; StartTime = $since } -MaxEvents 50 -ErrorAction Stop)
        foreach ($ev in $setupEvents) {
            foreach ($m in [regex]::Matches($ev.Message, '0[xX][0-9A-Fa-f]{8}')) {
                Add-ObservedCode -Code ('0x' + $m.Value.Substring(2).ToUpper()) -Source ('Setup event log ' + $ev.TimeCreated.ToString('yyyy-MM-dd')) -Sample ($ev.Message -split "`r?`n" | Select-Object -First 1)
            }
        }
    }
    catch { }
}

function Check-ComponentStore {
    if (-not (Get-Command Repair-WindowsImage -ErrorAction SilentlyContinue)) { return }
    try {
        $result = Repair-WindowsImage -Online -ScanHealth -ErrorAction Stop
        $state = $result.ImageHealthState
        if ($state -and $state -ne 'Healthy') {
            Add-Finding -Id 'CBS-HEALTH' -Severity 'Warning' -Area 'Component store' `
                -Title ('Component store state: ' + $state) `
                -Advice 'Run DISM restore-health to repair it.' -FixIds @('DismRestoreHealth')
        }
        else {
            Add-Finding -Id 'CBS-HEALTH-OK' -Severity 'Info' -Area 'Component store' -Title 'Component store is healthy.'
        }
    }
    catch {
        Add-Finding -Id 'CBS-HEALTH-ERR' -Severity 'Info' -Area 'Component store' `
            -Title 'Component store scan could not complete' -Detail $_.Exception.Message
    }
}

function Check-SystemFiles {
    $out = & sfc.exe /verifyonly 2>&1 | Out-String
    $exit = $LASTEXITCODE
    if ($out -match '(?i)did not find any integrity violations') {
        Add-Finding -Id 'SFC-VERIFY' -Severity 'Info' -Area 'System files' -Title 'SFC verify: no integrity violations.'
    }
    elseif ($out -match '(?i)found corrupt files|repair') {
        Add-Finding -Id 'SFC-VERIFY-CORRUPT' -Severity 'Warning' -Area 'System files' `
            -Title 'SFC verify found corrupted system files' `
            -Detail (($out -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 3) -join ' ')
            -FixIds @('SfcScan')
    }
    else {
        Add-Finding -Id 'SFC-VERIFY-UNKNOWN' -Severity 'Info' -Area 'System files' `
            -Title ('SFC verify finished with exit code ' + $exit + ' (output could not be classified)') `
            -Advice 'Run "sfc /scannow" if system file corruption is suspected.'
    }
}

#endregion Checks

#region Setup log analysis

function Get-SetupLogFindings {
    <#
      Pure log analyzer: reads setup logs and extracts error codes, 0xC1900101
      phase subcodes, suspect driver names, antivirus mentions and the last
      error lines. No Windows-only cmdlets, so it runs anywhere.
    #>
    [CmdletBinding()]
    param(
        [string[]]$Paths,
        [int]$TailLines = 4000
    )
    $result = [pscustomobject]@{
        Files       = @()
        Codes       = @{}
        SubCodes    = @{}
        Drivers     = @{}
        AvMentions  = @{}
        PatternHits = @{}
        LastErrors  = @()
    }
    $lastErrors = New-Object System.Collections.Generic.List[string]
    $avNames = @('avast', 'avg', 'kaspersky', 'bitdefender', 'eset', 'mcafee', 'norton', 'symantec', 'sophos', 'trend micro', 'ahnlab', 'zonealarm', 'comodo', 'sentinel', 'safenet')
    foreach ($path in $Paths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $result.Files += (Resolve-Path -LiteralPath $path).Path
        $lines = @(Get-Content -LiteralPath $path -Tail $TailLines -ErrorAction SilentlyContinue)
        foreach ($line in $lines) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $trim = $line.Trim()
            foreach ($m in [regex]::Matches($line, '0[xX][0-9A-Fa-f]{8}')) {
                $code = '0x' + $m.Value.Substring(2).ToUpper()
                if (-not $result.Codes.ContainsKey($code)) { $result.Codes[$code] = @{ Count = 0; Samples = @() } }
                $entry = $result.Codes[$code]
                $entry['Count'] = $entry['Count'] + 1
                if ($entry['Samples'].Count -lt 3 -and $entry['Samples'] -notcontains $trim) { $entry['Samples'] += $trim }
            }
            if ($line -match '0xC1900101') {
                foreach ($m in [regex]::Matches($line, '\b0x([0-9A-Fa-f]{5})\b')) {
                    $sub = ('0x' + $m.Groups[1].Value.ToUpper())
                    if (-not $result.SubCodes.ContainsKey($sub)) { $result.SubCodes[$sub] = @{ Count = 0; Samples = @() } }
                    $entry = $result.SubCodes[$sub]
                    $entry['Count'] = $entry['Count'] + 1
                    if ($entry['Samples'].Count -lt 3 -and $entry['Samples'] -notcontains $trim) { $entry['Samples'] += $trim }
                }
            }
            if ($line -match '(?i)fail|error|cannot|unable|incompatib|block|migrat|rollback|corrupt') {
                foreach ($m in [regex]::Matches($line, '(?i)\b([A-Za-z0-9_\-]+\.sys)\b')) {
                    $drv = $m.Groups[1].Value.ToLower()
                    if ($drv -in @('pagefile.sys', 'swapfile.sys', 'hiberfil.sys')) { continue }
                    if (-not $result.Drivers.ContainsKey($drv)) { $result.Drivers[$drv] = @{ Count = 0; Samples = @() } }
                    $entry = $result.Drivers[$drv]
                    $entry['Count'] = $entry['Count'] + 1
                    if ($entry['Samples'].Count -lt 2 -and $entry['Samples'] -notcontains $trim) { $entry['Samples'] += $trim }
                }
                foreach ($av in $avNames) {
                    if ($line -match ('(?i)\b' + [regex]::Escape($av))) {
                        if (-not $result.AvMentions.ContainsKey($av)) { $result.AvMentions[$av] = 0 }
                        $result.AvMentions[$av] = $result.AvMentions[$av] + 1
                    }
                }
            }
            foreach ($patternKb in $script:LogPatternKb) {
                if ($line -match $patternKb.Regex) {
                    if (-not $result.PatternHits.ContainsKey($patternKb.Id)) { $result.PatternHits[$patternKb.Id] = @{ Count = 0; Sample = '' } }
                    $entry = $result.PatternHits[$patternKb.Id]
                    $entry['Count'] = $entry['Count'] + 1
                    if (-not $entry['Sample']) { $entry['Sample'] = $trim }
                }
            }
            if ($line -match '(?i)\berror\b' -or $line -match '0x[0-9A-Fa-f]{8}') {
                if ($lastErrors.Count -ge 50) { $lastErrors.RemoveAt(0) }
                $lastErrors.Add($trim)
            }
        }
    }
    $result.LastErrors = @($lastErrors | Select-Object -Last 10)
    return $result
}

function Check-SetupLogs {
    $candidates = @()
    if ($LogPath) {
        $candidates += $LogPath
    }
    else {
        $candidates += ($env:SystemDrive + '\$WINDOWS.~BT\Sources\Panther')
        $candidates += ($env:SystemDrive + '\$WINDOWS.~BT\Sources\Rollback')
        $candidates += ($env:SystemDrive + '\$WINDOWS.~WS\Sources\Panther')
        $candidates += (Join-Path $env:windir 'Panther')
    }
    $files = @()
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $files += (Resolve-Path -LiteralPath $candidate).Path
        }
        elseif (Test-Path -LiteralPath $candidate) {
            try {
                $files += @(Get-ChildItem -LiteralPath $candidate -File -Filter '*.log' -ErrorAction Stop |
                            Where-Object { $_.Name -match '(?i)setup|mig|rollback' } |
                            ForEach-Object { $_.FullName })
            }
            catch { }
        }
    }
    $files = @($files | Select-Object -Unique)
    if ($files.Count -eq 0) {
        Add-Finding -Id 'SETUP-LOGS-NONE' -Severity 'Info' -Area 'Setup logs' `
            -Title 'No setup logs found' `
            -Detail 'Default Panther folders are empty. Run this after a failed upgrade attempt, or pass -LogPath.'
        return
    }
    $script:SetupLogsAnalyzed = $files
    Add-Finding -Id 'SETUP-LOGS' -Severity 'Info' -Area 'Setup logs' -Title ('Analyzing {0} setup log file(s)' -f $files.Count) -Detail (($files | ForEach-Object { Split-Path $_ -Leaf }) -join ', ')
    $analysis = Get-SetupLogFindings -Paths $files -TailLines $LogTailLines
    $source = 'setup logs'
    foreach ($code in $analysis.Codes.Keys) {
        $entry = $analysis.Codes[$code]
        $sample = ''
        if ($entry['Samples'].Count -gt 0) { $sample = [string]$entry['Samples'][0]; if ($sample.Length -gt 240) { $sample = $sample.Substring(0, 240) + '...' } }
        Add-ObservedCode -Code $code -Source $source -Count $entry['Count'] -Sample $sample
    }
    foreach ($sub in $analysis.SubCodes.Keys) {
        $entry = $analysis.SubCodes[$sub]
        $sample = ''
        if ($entry['Samples'].Count -gt 0) { $sample = [string]$entry['Samples'][0] }
        Add-ObservedSubCode -Code $sub -Source $source -Sample $sample
    }
    foreach ($drv in $analysis.Drivers.Keys) {
        $entry = $analysis.Drivers[$drv]
        $script:DriverHits[$drv] = @{ Count = $entry['Count']; Samples = $entry['Samples'] }
    }
    foreach ($av in $analysis.AvMentions.Keys) {
        $script:AvLogMentions[$av] = $analysis.AvMentions[$av]
    }
    if ($analysis.Drivers.Count -gt 0) {
        $names = @($analysis.Drivers.Keys | Sort-Object | Select-Object -First 15)
        Add-Finding -Id 'LOG-DRIVERS' -Severity 'Warning' -Area 'Setup logs' `
            -Title 'Driver names mentioned near errors' `
            -Detail ($names -join ', ') `
            -Advice 'The drivers the failing phase names are the prime suspects. The Risky fix can quarantine matching OEM driver packages.' `
            -FixIds @('QuarantineProblemDriver')
    }
    if ($analysis.AvMentions.Count -gt 0) {
        $names = @($analysis.AvMentions.Keys | Sort-Object)
        Add-Finding -Id 'LOG-AV' -Severity 'Warning' -Area 'Setup logs' `
            -Title ('Antivirus named in the logs: ' + ($names -join ', ')) `
            -Advice 'Uninstall or update that AV before retrying.' `
            -FixIds @('UninstallBlockingSoftware')
    }
    foreach ($hitId in $analysis.PatternHits.Keys) {
        $kb = $script:LogPatternKb | Where-Object { $_.Id -eq $hitId } | Select-Object -First 1
        if (-not $kb) { continue }
        $entry = $analysis.PatternHits[$hitId]
        $detail = ('Detected x{0}. Last: {1}' -f $entry['Count'], $entry['Sample'])
        if ($detail.Length -gt 400) { $detail = $detail.Substring(0, 400) + '...' }
        Add-Finding -Id ('LOG-' + $kb.Id) -Severity $kb.Severity -Area 'Setup logs' `
            -Title $kb.Title -Detail $detail -Advice $kb.Advice -FixIds $kb.FixIds
    }
    if ($analysis.LastErrors.Count -gt 0) {
        Add-Finding -Id 'LOG-LAST-ERRORS' -Severity 'Info' -Area 'Setup logs' `
            -Title 'Last error lines from the setup logs' `
            -Detail (($analysis.LastErrors | ForEach-Object { $t = $_; if ($t.Length -gt 220) { $t = $t.Substring(0, 220) + '...' }; $t }) -join ' || ')
    }
}

#endregion Setup log analysis

#region Fixes

function Invoke-CleanupSpace {
    if ($script:SetupRunning) { throw 'A setup process is running; not deleting upgrade temp folders.' }
    $targets = @(
        @{ Path = $env:TEMP; Whole = $false },
        @{ Path = (Join-Path $env:windir 'Temp'); Whole = $false },
        @{ Path = (Join-Path $env:windir 'SoftwareDistribution\Download'); Whole = $false },
        @{ Path = ($env:SystemDrive + '\$WINDOWS.~BT'); Whole = $true },
        @{ Path = ($env:SystemDrive + '\$WINDOWS.~WS'); Whole = $true }
    )
    $freed = 0
    foreach ($t in $targets) {
        $p = $t.Path
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
        $size = Get-DirSize $p
        if ($t.Whole) {
            Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue |
                Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
        $remaining = 0
        if (Test-Path -LiteralPath $p) { $remaining = Get-DirSize $p }
        $freed += [Math]::Max(0, $size - $remaining)
        Write-Info ('  cleaned ' + $p + ' (' + (Format-Size ([Math]::Max(0, $size - $remaining))) + ' approx)')
    }
    if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {
        try { Delete-DeliveryOptimizationCache -Force -ErrorAction Stop; Write-Info '  Delivery Optimization cache cleared.' } catch { }
    }
    Write-Ok ('Cleanup done, roughly ' + (Format-Size $freed) + ' considered.')
}

function Invoke-ResetWuServices {
    $start = @('wuauserv', 'bits', 'cryptsvc')
    foreach ($name in @('wuauserv', 'bits', 'cryptsvc', 'msiserver', 'appidsvc', 'dosvc', 'usosvc')) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        try {
            if ($svc.StartType -eq 'Disabled') {
                Set-Service -Name $name -StartupType Manual -ErrorAction Stop
                Write-Info ('  ' + $name + ': Disabled -> Manual')
            }
            if ($start -contains $name -and $svc.Status -ne 'Running') {
                Start-Service -Name $name -ErrorAction Stop
                Write-Info ('  ' + $name + ': started')
            }
        }
        catch { Write-Warn ('  ' + $name + ': ' + $_.Exception.Message) }
    }
    Write-Ok 'Windows Update services checked.'
}

function Invoke-ResetWuComponents {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    foreach ($name in @('wuauserv', 'bits', 'cryptsvc')) {
        Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
    }
    $pairs = @(
        @{ Path = (Join-Path $env:windir 'SoftwareDistribution'); New = ('SoftwareDistribution.old-' + $stamp) },
        @{ Path = (Join-Path $env:windir 'System32\catroot2'); New = ('catroot2.old-' + $stamp) }
    )
    foreach ($pair in $pairs) {
        if (Test-Path -LiteralPath $pair.Path) {
            try {
                Rename-Item -LiteralPath $pair.Path -NewName $pair.New -ErrorAction Stop
                Write-Info ('  renamed ' + (Split-Path $pair.Path -Leaf) + ' -> ' + $pair.New)
            }
            catch { Write-Warn ('  could not rename ' + $pair.Path + ': ' + $_.Exception.Message) }
        }
    }
    $dlls = @('atl.dll', 'urlmon.dll', 'mshtml.dll', 'shdocvw.dll', 'browseui.dll', 'jscript.dll', 'vbscript.dll',
        'scrrun.dll', 'msxml.dll', 'msxml3.dll', 'msxml6.dll', 'actxprxy.dll', 'softpub.dll', 'wintrust.dll',
        'dssenh.dll', 'rsaenh.dll', 'gpkcsp.dll', 'sccbase.dll', 'slbcsp.dll', 'cryptdlg.dll', 'oleaut32.dll',
        'ole32.dll', 'shell32.dll', 'initpki.dll', 'wuapi.dll', 'wuaueng.dll', 'wucltux.dll', 'wups.dll',
        'wups2.dll', 'wuwebv.dll', 'qmgr.dll')
    foreach ($dll in $dlls) {
        $full = Join-Path (Join-Path $env:windir 'System32') $dll
        if (Test-Path -LiteralPath $full) {
            & regsvr32.exe /s $full 2>&1 | Out-Null
        }
    }
    Start-Service -Name cryptsvc -ErrorAction SilentlyContinue
    Start-Service -Name wuauserv -ErrorAction SilentlyContinue
    Start-Service -Name bits -ErrorAction SilentlyContinue
    Write-Ok 'Windows Update components reset (old folders kept for rollback).'
}

function Invoke-SfcScan {
    Write-Action 'Running sfc /scannow (may take several minutes)...'
    $out = & sfc.exe /scannow 2>&1 | Out-String
    $tail = ($out -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 4) -join ' '
    Write-Info ('  ' + $tail)
    Write-Ok 'SFC finished.'
}

function Invoke-DismRestoreHealth {
    if (-not (Get-Command Repair-WindowsImage -ErrorAction SilentlyContinue)) { throw 'DISM module not available.' }
    Write-Action 'Running DISM restore-health (may take several minutes)...'
    $result = Repair-WindowsImage -Online -RestoreHealth -ErrorAction Stop
    Write-Info ('  Image health: ' + $result.ImageHealthState)
    Write-Ok 'DISM restore-health finished.'
}

function Invoke-ChkdskScan {
    Write-Action 'Scanning C: (online, read-only)...'
    if (Get-Command Repair-Volume -ErrorAction SilentlyContinue) {
        $result = Repair-Volume -DriveLetter C -Scan -ErrorAction Stop
        $text = ($result | Out-String).Trim()
        if ($text) { Write-Info ('  ' + ($text -replace "`r?`n", ' ')) }
        Write-Ok 'Volume scan finished.'
    }
    else {
        & chkdsk.exe C: /scan 2>&1 | Out-Null
        Write-Ok ('chkdsk /scan finished with exit code ' + $LASTEXITCODE + '.')
    }
}

function Invoke-CreateRestorePoint {
    try { Enable-ComputerRestore -Drive ($env:SystemDrive + '\') -ErrorAction SilentlyContinue } catch { }
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $oldFreq = $null
    $hadFreq = $false
    if (Test-Path $key) {
        $prop = Get-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue
        if ($prop) { $oldFreq = $prop.SystemRestorePointCreationFrequency; $hadFreq = $true }
    }
    else { New-Item -Path $key -Force | Out-Null }
    try {
        Set-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -Value 0 -Type DWord -ErrorAction Stop
        Write-Action 'Creating a restore point (can take a few minutes)...'
        Checkpoint-Computer -Description ('Before Windows upgrade repair ' + (Get-Date -Format 'yyyy-MM-dd HH:mm')) -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        Write-Ok 'Restore point created.'
    }
    finally {
        if ($hadFreq) { Set-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -Value $oldFreq -Type DWord -ErrorAction SilentlyContinue }
        else { Remove-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue }
    }
}

function Invoke-ChkdskFix {
    Write-Action 'Scheduling an offline chkdsk /f for C: ...'
    if (Get-Command Repair-Volume -ErrorAction SilentlyContinue) {
        Repair-Volume -DriveLetter C -OfflineScanAndFix -ErrorAction Stop | Out-Null
    }
    else {
        & cmd.exe /c 'echo Y| chkdsk C: /f' 2>&1 | Out-Null
    }
    Write-Ok 'Chkdsk scheduled. Reboot NOW and let it finish before retrying the upgrade.'
}

function Invoke-ComponentCleanup {
    if (-not (Get-Command Repair-WindowsImage -ErrorAction SilentlyContinue)) { throw 'DISM module not available.' }
    Write-Action 'Component store cleanup (can take a long time)...'
    Repair-WindowsImage -Online -StartComponentCleanup -ErrorAction Stop | Out-Null
    Write-Ok 'Component cleanup finished.'
}

function Invoke-ClearPendingReboot {
    $backupDir = Join-Path $script:OutputDir 'registry-backups'
    if (-not (Test-Path $backupDir)) { New-Item -Path $backupDir -ItemType Directory -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $cbs = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $wu = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    if (Test-Path ('HKLM:\' + ($cbs -replace '^HKLM\\', ''))) {
        Backup-RegistryKey -Key $cbs -File (Join-Path $backupDir ('cbs-rebootpending-' + $stamp + '.reg')) | Out-Null
        Remove-Item -LiteralPath ('HKLM:\' + ($cbs -replace '^HKLM\\', '')) -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path ('HKLM:\' + ($wu -replace '^HKLM\\', ''))) {
        Backup-RegistryKey -Key $wu -File (Join-Path $backupDir ('wu-rebootrequired-' + $stamp + '.reg')) | Out-Null
        Remove-Item -LiteralPath ('HKLM:\' + ($wu -replace '^HKLM\\', '')) -Recurse -Force -ErrorAction SilentlyContinue
    }
    $smKey = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
    Backup-RegistryKey -Key $smKey -File (Join-Path $backupDir ('session-manager-' + $stamp + '.reg')) | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Updates' -Name UpdateExeVolatile -ErrorAction SilentlyContinue
    Write-Ok ('Pending-reboot flags cleared. Backups saved in ' + $backupDir + '. Reboot now.')
}

function Invoke-ClearUpgradeBlockPolicies {
    $backupDir = Join-Path $script:OutputDir 'registry-backups'
    if (-not (Test-Path $backupDir)) { New-Item -Path $backupDir -ItemType Directory -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $keys = @(
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU',
        'HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    )
    $values = @(
        'TargetReleaseVersion', 'TargetReleaseVersionInfo', 'DeferFeatureUpdates',
        'DeferFeatureUpdatesPeriodInDays', 'BranchReadinessLevel', 'PauseFeatureUpdatesStartTime',
        'PauseFeatureUpdatesEndTime', 'PauseUpdatesExpiryTime', 'ProductVersion', 'DisableWUfBSafeguards'
    )
    foreach ($key in $keys) {
        $regPath = 'HKLM:\' + ($key -replace '^HKLM\\', '')
        if (-not (Test-Path $regPath)) { continue }
        Backup-RegistryKey -Key $key -File (Join-Path $backupDir (($key -replace '[\\:]', '_') + '-' + $stamp + '.reg')) | Out-Null
        foreach ($value in $values) {
            Remove-ItemProperty -Path $regPath -Name $value -ErrorAction SilentlyContinue
        }
    }
    Write-Ok ('Upgrade-blocking values removed. Backups in ' + $backupDir + '.')
}

function Invoke-SuspendBitlocker {
    try { $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop } catch { throw 'BitLocker not available.' }
    $hasRecovery = @($bl.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' }).Count -gt 0
    if (-not $hasRecovery) { throw 'No recovery password protector - back up the recovery key before suspending BitLocker.' }
    Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 2 -ErrorAction Stop | Out-Null
    Write-Ok 'BitLocker suspended for the next 2 reboots (protectors stay intact).'
}

function Invoke-UninstallBlockingSoftware {
    if ($script:DetectedBlockers.Count -eq 0) { Write-Info 'No known blocking software detected.'; return }
    foreach ($app in $script:DetectedBlockers) {
        $cmd = $app.QuietUninstallString
        if (-not $cmd) { $cmd = $app.UninstallString }
        if (-not $cmd) { Write-Warn ('No uninstall command for ' + $app.DisplayName); continue }
        Write-Action ('Uninstalling: ' + $app.DisplayName)
        $exe = $null
        $argList = ''
        if ($cmd -match '(?i)msiexec') {
            $guid = [regex]::Match($cmd, '\{[0-9A-Fa-f\-]{36}\}').Value
            if ($guid) { $exe = 'msiexec.exe'; $argList = ('/x ' + $guid + ' /qn /norestart') }
        }
        if (-not $exe) {
            $trimmed = $cmd.Trim()
            if ($trimmed.StartsWith('"')) {
                $q = $trimmed.IndexOf('"', 1)
                $exe = $trimmed.Substring(1, $q - 1)
                $argList = $trimmed.Substring($q + 1).Trim()
            }
            else {
                $sp = $trimmed.IndexOf(' ')
                if ($sp -lt 0) { $exe = $trimmed } else { $exe = $trimmed.Substring(0, $sp); $argList = $trimmed.Substring($sp + 1) }
            }
        }
        try {
            $silent = ($argList -match '(?i)/q|/s\b|silent') -or ($exe -match '(?i)msiexec')
            Write-Info ('  ' + $exe + ' ' + $argList)
            if ($silent) {
                if ($argList) {
                    $p = Start-Process -FilePath $exe -ArgumentList $argList -Wait -PassThru -ErrorAction Stop
                }
                else {
                    $p = Start-Process -FilePath $exe -Wait -PassThru -ErrorAction Stop
                }
                Write-Info ('  exit code: ' + $p.ExitCode)
            }
            else {
                if ($argList) {
                    Start-Process -FilePath $exe -ArgumentList $argList -ErrorAction Stop | Out-Null
                }
                else {
                    Start-Process -FilePath $exe -ErrorAction Stop | Out-Null
                }
                Write-Warn '  Uninstaller opened without silent switches - finish it manually, then re-run the troubleshooter.'
            }
        }
        catch { Write-Warn ('  failed: ' + $_.Exception.Message) }
    }
}

function Invoke-QuarantineProblemDriver {
    if ($script:DriverHits.Count -eq 0) { Write-Info 'No suspect drivers were extracted from the logs.'; return }
    Write-Action 'Matching suspect drivers against installed OEM driver packages (this can take a minute)...'
    $oem = @(Get-WindowsDriver -Online -All -ErrorAction Stop | Where-Object { $_.Driver -match '^oem\d+\.inf$' })
    $matched = @{}
    foreach ($name in $script:DriverHits.Keys) {
        foreach ($d in $oem) {
            if (-not $d.OriginalFileName) { continue }
            $file = [System.IO.Path]::GetFileName($d.OriginalFileName).ToLower()
            if ($file -eq $name) { $matched[$d.Driver] = $d }
        }
    }
    if ($matched.Count -eq 0) {
        Write-Info 'Suspect drivers are inbox drivers or not installed as OEM packages - nothing quarantined automatically.'
        return
    }
    foreach ($d in $matched.Values) {
        Write-Warn ('OEM driver: {0} | {1} | {2} | class {3}' -f $d.Driver, $d.OriginalFileName, $d.ProviderName, $d.ClassName)
        if (-not $script:AssumeYes) {
            $answer = Read-HostSafe 'Remove this driver package? Type REMOVE to confirm'
            if ($answer -ne 'REMOVE') { Write-Info '  skipped'; continue }
        }
        try {
            Remove-WindowsDriver -Online -Driver $d.Driver -ErrorAction Stop | Out-Null
            Write-Ok ('  removed ' + $d.Driver)
        }
        catch { Write-Warn ('  could not remove ' + $d.Driver + ': ' + $_.Exception.Message) }
    }
}

function Invoke-StartUpgradeRetry {
    if (-not $SetupPath) {
        throw 'Pass -SetupPath with the path to setup.exe from the 25H2 installer.'
    }
    if (-not (Test-Path -LiteralPath $SetupPath)) {
        throw ('setup.exe not found at ' + $SetupPath + '. Mount the ISO (or point to the extracted installer folder) and use its real path.')
    }
    Write-Action ('Starting upgrade: ' + $SetupPath + ' /auto upgrade /noreboot /DynamicUpdate Disable')
    $p = Start-Process -FilePath $SetupPath -ArgumentList '/auto upgrade /noreboot /DynamicUpdate Disable' -Wait -PassThru -ErrorAction Stop
    $code = $p.ExitCode
    Write-Info ('  setup exit code: {0} (0x{1:X8})' -f $code, $code)
    if ($code -eq 0) { Write-Ok 'Setup reported success. Reboot to finish.' }
    else { Write-Warn 'Setup did not complete; check the new Panther logs and run this script again.' }
}

function Invoke-BackupBcd {
    $dir = Join-Path $script:OutputDir 'bcd-backup'
    if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $enumFile = Join-Path $dir ('bcdedit-enum-all-' + $stamp + '.txt')
    & bcdedit.exe /enum all /v 2>&1 | Out-File -FilePath $enumFile -Encoding UTF8
    Write-Info ('  BCD inventory saved to ' + $enumFile)
    $exportFile = Join-Path $dir ('bcd-export-' + $stamp)
    $out = & bcdedit.exe /export $exportFile 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        Write-Ok ('BCD exported to ' + $exportFile)
    }
    else {
        Write-Warn ('bcdedit /export failed: ' + (($out -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -First 2) -join ' '))
        # fallback: save the mounted BCD hive itself
        $hive = Join-Path $dir ('bcd-hive-' + $stamp + '.hive')
        & reg.exe save 'HKLM\BCD00000000' $hive /y 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Ok ('BCD hive saved to ' + $hive) }
        else { Write-Warn 'Could not save the BCD hive either - copy the BCD file from the EFI partition manually.' }
    }
}

function Get-FreeDriveLetter {
    foreach ($letter in ([char[]]'ZYXWVUTSRQPONMLKJIHGFED')) {
        if (-not (Get-PSDrive -Name $letter -ErrorAction SilentlyContinue) -and -not (Test-Path ($letter.ToString() + ':\'))) {
            return $letter
        }
    }
    throw 'No free drive letter found.'
}

function Invoke-DiskpartScript {
    param([string[]]$Lines)
    $scriptFile = Join-Path $env:TEMP ('diskpart-' + [guid]::NewGuid().ToString('N') + '.txt')
    try {
        Set-Content -LiteralPath $scriptFile -Value ($Lines -join "`r`n") -Encoding ASCII
        $out = & diskpart.exe /s $scriptFile 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw ('diskpart failed: ' + ($out.Trim() -replace "`r?`n", ' ')) }
        return $out
    }
    finally { Remove-Item -LiteralPath $scriptFile -Force -ErrorAction SilentlyContinue }
}

function Mount-EfiPartition {
    param($Partition)
    if ($Partition.DriveLetter -and [int][char]$Partition.DriveLetter -ne 0) { return $Partition.DriveLetter.ToString() }
    $letter = Get-FreeDriveLetter
    Invoke-DiskpartScript -Lines @(
        ('select disk ' + $Partition.DiskNumber),
        ('select partition ' + $Partition.PartitionNumber),
        ('assign letter=' + $letter)
    ) | Out-Null
    Start-Sleep -Seconds 1
    return $letter.ToString()
}

function Dismount-EfiPartition {
    param($Partition, [string]$Letter)
    Invoke-DiskpartScript -Lines @(
        ('select disk ' + $Partition.DiskNumber),
        ('select partition ' + $Partition.PartitionNumber),
        ('remove letter=' + $Letter)
    ) | Out-Null
}

function Invoke-RemoveDanglingBcdReferences {
    $dangling = @(Get-DanglingBcdReferences)
    if ($dangling.Count -eq 0) { Write-Info 'No dangling BCD references found.'; return }
    Write-Warn ('Dangling references: ' + (($dangling | ForEach-Object { '{0} of {1}' -f $_.Name, $_.From }) -join '; '))
    if (-not $script:AssumeYes) {
        $answer = Read-HostSafe ('Type CLEAN to remove these ' + $dangling.Count + ' dangling reference(s)')
        if ($answer -ne 'CLEAN') { Write-Info 'Skipped.'; return }
    }
    Invoke-BackupBcd
    foreach ($ref in $dangling) {
        $bcdArgs = $null
        switch ($ref.Name) {
            'inherit' { $bcdArgs = @('/deletevalue', $ref.From, 'inherit') }
            'recoverysequence' { $bcdArgs = @('/deletevalue', $ref.From, 'recoverysequence') }
            'resumeobject' { $bcdArgs = @('/deletevalue', $ref.From, 'resumeobject') }
            'default' { $bcdArgs = @('/deletevalue', $ref.From, 'default') }
            'displayorder' { $bcdArgs = @('/displayorder', $ref.To, '/remove') }
            'toolsdisplayorder' { $bcdArgs = @('/toolsdisplayorder', $ref.To, '/remove') }
        }
        if (-not $bcdArgs) { Write-Info ('  no automatic cleanup for ' + $ref.Name); continue }
        $out = & bcdedit.exe @bcdArgs 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) { Write-Ok ('  removed ' + $ref.Name + ' of ' + $ref.From) }
        else { Write-Warn ('  failed: ' + $ref.Name + ' of ' + $ref.From + ': ' + ($out.Trim() -replace "`r?`n", ' ')) }
    }
    $tmp = Join-Path $env:TEMP ('bcd-verify-' + [guid]::NewGuid().ToString('N'))
    & bcdedit.exe /export $tmp 2>&1 | Out-Null
    $verify = $LASTEXITCODE
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    if ($verify -eq 0) { Write-Ok 'BCD can now be cloned - the "Update Boot Code" failure should be gone.' }
    else { Write-Warn 'BCD still cannot be cloned; try the bcdboot rebuild (RepairBcd).' }
}

function Invoke-RepairBcd {
    $esp = @(Get-Partition -ErrorAction Stop | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' })
    if ($esp.Count -eq 0) { throw 'No EFI system partition found (legacy BIOS system?) - repair manually with bootrec.' }
    $espPart = $esp | Select-Object -First 1
    foreach ($candidate in $esp) {
        $l = $candidate.DriveLetter
        if ($l -and [int][char]$l -ne 0 -and (Test-Path ((($l.ToString()) + ':\') + 'EFI\Microsoft\Boot'))) { $espPart = $candidate; break }
    }
    Write-Warn ('Rebuilding boot files on the EFI partition (disk {0}, partition {1}). Make sure the BitLocker recovery key is available.' -f $espPart.DiskNumber, $espPart.PartitionNumber)
    if (-not $script:AssumeYes) {
        $answer = Read-HostSafe 'Type REBUILD to continue'
        if ($answer -ne 'REBUILD') { Write-Info 'Skipped.'; return }
    }
    Invoke-BackupBcd
    $assigned = $false
    $letter = $null
    if ($espPart.DriveLetter -and [int][char]$espPart.DriveLetter -ne 0) {
        $letter = $espPart.DriveLetter.ToString()
    }
    else {
        $letter = Mount-EfiPartition -Partition $espPart
        $assigned = $true
        Write-Info ('  temporarily mounted the EFI partition as ' + $letter + ':')
    }
    try {
        $espPath = $letter + ':'
        Write-Action ('bcdboot ' + $env:windir + ' /s ' + $espPath + ' /f UEFI')
        $out = & bcdboot.exe $env:windir /s $espPath /f UEFI 2>&1 | Out-String
        $code = $LASTEXITCODE
        Write-Info ('  ' + ($out.Trim() -replace "`r?`n", ' '))
        if ($code -ne 0) { throw ('bcdboot failed with exit code ' + $code) }
        Write-Ok 'Boot files rebuilt.'
        $tmp = Join-Path $env:TEMP ('bcd-verify-' + [guid]::NewGuid().ToString('N'))
        & bcdedit.exe /export $tmp 2>&1 | Out-Null
        $verify = $LASTEXITCODE
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        if ($verify -eq 0) { Write-Ok 'BCD can now be cloned - the "Update Boot Code" failure should be gone.' }
        else { Write-Warn 'BCD still cannot be cloned. Check the EFI partition file system and the BCD entries manually.' }
    }
    finally {
        if ($assigned) {
            Dismount-EfiPartition -Partition $espPart -Letter $letter
            Write-Info ('  removed the temporary drive letter ' + $letter + ':')
        }
    }
}

#endregion Fixes

#region Fix registry (risk levels)

$script:FixRegistry = [ordered]@{
    'CleanupSpace'             = @{ Risk = 'Safe'; Title = 'Free disk space and clear upgrade/update caches'; Action = { Invoke-CleanupSpace } }
    'ResetWuServices'          = @{ Risk = 'Safe'; Title = 'Restore Windows Update service startup types and start them'; Action = { Invoke-ResetWuServices } }
    'ResetWuComponents'        = @{ Risk = 'Safe'; Title = 'Reset Windows Update components (rename caches, re-register DLLs)'; Action = { Invoke-ResetWuComponents } }
    'SfcScan'                  = @{ Risk = 'Safe'; Title = 'Run sfc /scannow'; Action = { Invoke-SfcScan } }
    'DismRestoreHealth'        = @{ Risk = 'Safe'; Title = 'Run DISM restore-health'; Action = { Invoke-DismRestoreHealth } }
    'ChkdskScan'               = @{ Risk = 'Safe'; Title = 'Scan C: for file-system errors (read-only)'; Action = { Invoke-ChkdskScan } }
    'CreateRestorePoint'       = @{ Risk = 'Safe'; Title = 'Create a System Restore point'; Action = { Invoke-CreateRestorePoint } }
    'BackupBcd'                = @{ Risk = 'Safe'; Title = 'Back up the BCD store (export + hive copy + inventory)'; Action = { Invoke-BackupBcd } }
    'ChkdskFix'                = @{ Risk = 'Moderate'; Title = 'Schedule chkdsk /f (offline repair at next boot)'; Action = { Invoke-ChkdskFix } }
    'ComponentCleanup'         = @{ Risk = 'Moderate'; Title = 'Clean up the component store (DISM StartComponentCleanup)'; Action = { Invoke-ComponentCleanup } }
    'ClearPendingReboot'       = @{ Risk = 'Moderate'; Title = 'Clear stuck pending-reboot flags (registry backup taken)'; Action = { Invoke-ClearPendingReboot } }
    'ClearUpgradeBlockPolicies' = @{ Risk = 'Moderate'; Title = 'Remove upgrade-blocking/pinning policies (registry backup taken)'; Action = { Invoke-ClearUpgradeBlockPolicies } }
    'SuspendBitlocker'         = @{ Risk = 'Moderate'; Title = 'Suspend BitLocker for 2 reboots (keeps protectors)'; Action = { Invoke-SuspendBitlocker } }
    'UninstallBlockingSoftware' = @{ Risk = 'Risky'; Title = 'Uninstall detected blocking software (AV, vendor utilities)'; Action = { Invoke-UninstallBlockingSoftware } }
    'QuarantineProblemDriver'  = @{ Risk = 'Risky'; Title = 'Remove suspect OEM driver packages named in the logs'; Action = { Invoke-QuarantineProblemDriver } }
    'RepairBcd'                = @{ Risk = 'Risky'; Title = 'Rebuild the boot files on the EFI partition (bcdboot)'; Action = { Invoke-RepairBcd } }
    'RemoveDanglingBcdReferences' = @{ Risk = 'Risky'; Title = 'Remove BCD values that point at missing objects'; Action = { Invoke-RemoveDanglingBcdReferences } }
    'StartUpgradeRetry'        = @{ Risk = 'Risky'; Title = 'Retry the upgrade with setup.exe from the installer'; Action = { Invoke-StartUpgradeRetry } }
}

function Get-RiskRank {
    param([string]$Risk)
    switch ($Risk) {
        'Safe' { return 1 }
        'Moderate' { return 2 }
        'Risky' { return 3 }
        default { return 99 }
    }
}

function Show-FixPlan {
    $seen = @{}
    $any = $false
    foreach ($finding in $script:Findings) {
        foreach ($fixId in $finding.FixIds) {
            if ($seen.ContainsKey($fixId)) { continue }
            $seen[$fixId] = $true
            $fix = $script:FixRegistry[$fixId]
            if (-not $fix) { continue }
            $any = $true
            $allowed = (Get-RiskRank $fix.Risk) -le (Get-RiskRank $MaxRisk)
            $mark = ' '
            if ($allowed) { $mark = '*' }
            Write-Host ('  [{0}] {1,-27} {2,-8} {3}' -f $mark, $fixId, $fix.Risk, $fix.Title)
        }
    }
    if (-not $any) { Write-Info 'No fixes suggested.'; return }
    Write-Host ''
    Write-Info ('[*] = would run with -Fix -MaxRisk ' + $MaxRisk)
    Write-Info ('Apply: .\Repair-WindowsUpgrade.ps1 -Fix -MaxRisk ' + $MaxRisk)
}

function Get-FixPlan {
    $seen = @{}
    $plan = @()
    foreach ($finding in $script:Findings) {
        foreach ($fixId in $finding.FixIds) {
            if ($seen.ContainsKey($fixId)) { continue }
            $seen[$fixId] = $true
            if ($script:FixRegistry.Contains($fixId)) { $plan += $fixId }
        }
    }
    # Retry is not attached to a finding: it runs last, only when an installer is given.
    if ($SetupPath -and -not $seen.ContainsKey('StartUpgradeRetry')) {
        $plan += 'StartUpgradeRetry'
    }
    return $plan
}

function Invoke-FixPlan {
    $plan = @(Get-FixPlan)
    $retry = ($plan -contains 'StartUpgradeRetry')
    $plan = @($plan | Where-Object { $_ -ne 'StartUpgradeRetry' })
    if ($plan.Count -eq 0 -and -not $retry) { Write-Info 'No fixes to apply.'; return }
    foreach ($fixId in $plan) {
        $fix = $script:FixRegistry[$fixId]
        $rank = Get-RiskRank $fix.Risk
        if ($rank -gt (Get-RiskRank $MaxRisk)) {
            Write-Info ('Skipping ' + $fixId + ' (' + $fix.Risk + ') - raise -MaxRisk to include it.')
            $script:FixResults += [pscustomobject]@{ FixId = $fixId; Risk = $fix.Risk; Title = $fix.Title; Status = 'Skipped'; Message = 'Risk above MaxRisk' }
            continue
        }
        if ($WhatIfPreference) {
            Write-Info ('WhatIf: would run ' + $fixId)
            $script:FixResults += [pscustomobject]@{ FixId = $fixId; Risk = $fix.Risk; Title = $fix.Title; Status = 'WhatIf'; Message = '' }
            continue
        }
        if ($rank -gt 1 -and -not $script:AssumeYes) {
            $answer = Read-HostSafe ('Apply ' + $fix.Risk + ' fix "' + $fix.Title + '"? (y/N)')
            if ($answer -notmatch '^(?i)y(es)?$') {
                Write-Info ('Skipped ' + $fixId)
                $script:FixResults += [pscustomobject]@{ FixId = $fixId; Risk = $fix.Risk; Title = $fix.Title; Status = 'Skipped'; Message = 'Declined by user' }
                continue
            }
        }
        Write-Section ('FIX ' + $fixId + ' (' + $fix.Risk + '): ' + $fix.Title)
        try {
            & $fix.Action
            $script:FixResults += [pscustomobject]@{ FixId = $fixId; Risk = $fix.Risk; Title = $fix.Title; Status = 'Applied'; Message = '' }
        }
        catch {
            Write-Warn ('Fix ' + $fixId + ' failed: ' + $_.Exception.Message)
            $script:FixResults += [pscustomobject]@{ FixId = $fixId; Risk = $fix.Risk; Title = $fix.Title; Status = 'Failed'; Message = $_.Exception.Message }
        }
    }
    if (-not $retry) { return }
    # The retry is explicit consent (-SetupPath given): it runs regardless of
    # -MaxRisk, but only after a confirmation prompt unless -Yes.
    $fix = $script:FixRegistry['StartUpgradeRetry']
    if ($WhatIfPreference) {
        Write-Info ('WhatIf: would start the upgrade with ' + $SetupPath)
        $script:FixResults += [pscustomobject]@{ FixId = 'StartUpgradeRetry'; Risk = $fix.Risk; Title = $fix.Title; Status = 'WhatIf'; Message = '' }
        return
    }
    if (-not $script:AssumeYes) {
        $answer = Read-HostSafe ('Start the upgrade now with ' + $SetupPath + '? (y/N)')
        if ($answer -notmatch '^(?i)y(es)?$') {
            Write-Info 'Retry skipped.'
            $script:FixResults += [pscustomobject]@{ FixId = 'StartUpgradeRetry'; Risk = $fix.Risk; Title = $fix.Title; Status = 'Skipped'; Message = 'Declined by user' }
            return
        }
    }
    Write-Section ('FIX StartUpgradeRetry (' + $fix.Risk + '): ' + $fix.Title)
    try {
        Invoke-StartUpgradeRetry
        $script:FixResults += [pscustomobject]@{ FixId = 'StartUpgradeRetry'; Risk = $fix.Risk; Title = $fix.Title; Status = 'Applied'; Message = '' }
    }
    catch {
        Write-Warn ('Retry failed: ' + $_.Exception.Message)
        $script:FixResults += [pscustomobject]@{ FixId = 'StartUpgradeRetry'; Risk = $fix.Risk; Title = $fix.Title; Status = 'Failed'; Message = $_.Exception.Message }
    }
}

#endregion Fix registry (risk levels)

#region Report

function Get-UniqueLogName {
    # Builds a collision-free file name from the last three folders of the path,
    # e.g. C:\$WINDOWS.~BT\Sources\Panther\setupact.log -> _WINDOWS.~BT-Sources-Panther-setupact.log
    param([string]$FullName)
    $segments = @()
    $dirInfo = Split-Path $FullName -Parent
    for ($i = 0; $i -lt 3 -and $dirInfo; $i++) {
        $segments = @((Split-Path $dirInfo -Leaf)) + $segments
        $dirInfo = Split-Path $dirInfo -Parent
    }
    $prefix = ($segments -join '-') -replace '[^A-Za-z0-9\-\.]', '_'
    return ($prefix + '-' + (Split-Path $FullName -Leaf))
}

function Save-SetupLogs {
    $dir = Join-Path $script:OutputDir 'SetupLogs'
    $sources = @()
    if ($LogPath) { $sources += $LogPath }
    else {
        $sources += ($env:SystemDrive + '\$WINDOWS.~BT\Sources\Panther')
        $sources += ($env:SystemDrive + '\$WINDOWS.~WS\Sources\Panther')
        $sources += (Join-Path $env:windir 'Panther')
    }
    $copied = 0
    foreach ($src in $sources) {
        if (-not (Test-Path -LiteralPath $src)) { continue }
        if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
        $files = @()
        if (Test-Path -LiteralPath $src -PathType Leaf) { $files = @(Get-Item -LiteralPath $src) }
        else { $files = @(Get-ChildItem -LiteralPath $src -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)setup|mig|rollback' }) }
        foreach ($f in $files) {
            $target = Join-Path $dir (Get-UniqueLogName $f.FullName)
            try { Copy-Item -LiteralPath $f.FullName -Destination $target -Force -ErrorAction Stop; $copied++ } catch { }
        }
    }
    if ($copied -gt 0) { Write-Info ('Saved ' + $copied + ' setup log file(s) to ' + $dir) }
}

function Export-Report {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $hostName = $env:COMPUTERNAME
    if (-not $hostName) { try { $hostName = [System.Net.Dns]::GetHostName() } catch { $hostName = 'unknown-host' } }
    $lines = @()
    $lines += '# Windows Upgrade Troubleshooter Report'
    $lines += ''
    $lines += ('- Generated: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    $lines += ('- Computer: ' + $hostName)
    $lines += ('- PowerShell: ' + $PSVersionTable.PSVersion.ToString() + ' on ' + [System.Environment]::OSVersion.VersionString)
    $lines += ('- Elevated: ' + $script:IsAdmin)
    $lines += ('- Mode: ' + $(if ($Fix) { 'Fix (MaxRisk ' + $MaxRisk + ')' } else { 'Report only' }))
    $lines += ''
    $counts = @{ Critical = 0; Warning = 0; Info = 0 }
    foreach ($f in $script:Findings) { $counts[$f.Severity] = $counts[$f.Severity] + 1 }
    $lines += '## Summary'
    $lines += ''
    $lines += ('| Severity | Count |')
    $lines += ('|---|---|')
    $lines += ('| Critical | ' + $counts['Critical'] + ' |')
    $lines += ('| Warning | ' + $counts['Warning'] + ' |')
    $lines += ('| Info | ' + $counts['Info'] + ' |')
    $lines += ''
    $lines += '## Findings'
    $lines += ''
    $rank = @{ Critical = 0; Warning = 1; Info = 2 }
    foreach ($f in ($script:Findings | Sort-Object -Property @{ Expression = { $rank[$_.Severity] } }, Id)) {
        $lines += ('### [{0}] {1}  ({2})' -f $f.Severity, $f.Title, $f.Id)
        $lines += ''
        if ($f.Area) { $lines += ('- Area: ' + $f.Area) }
        if ($f.Detail) { $lines += ('- Detail: ' + $f.Detail) }
        if ($f.Advice) { $lines += ('- Advice: ' + $f.Advice) }
        if ($f.FixIds.Count -gt 0) {
            $fixText = @()
            foreach ($id in $f.FixIds) {
                $fix = $script:FixRegistry[$id]
                if ($fix) { $fixText += ($id + ' (' + $fix.Risk + ')') } else { $fixText += $id }
            }
            $lines += ('- Suggested fixes: ' + ($fixText -join ', '))
        }
        $lines += ''
    }
    if ($script:ObservedCodes.Count -gt 0) {
        $lines += '## Error codes observed'
        $lines += ''
        foreach ($code in ($script:ObservedCodes.Keys | Sort-Object)) {
            $entry = $script:ObservedCodes[$code]
            $lines += ('- ' + $code + ' x' + $entry['Count'] + ' (' + ($entry['Sources'] -join ', ') + ')')
        }
        $lines += ''
    }
    if ($script:FixResults.Count -gt 0) {
        $lines += '## Fixes'
        $lines += ''
        foreach ($r in $script:FixResults) {
            $lines += ('- **{0}** [{1}] {2} - {3} {4}' -f $r.FixId, $r.Risk, $r.Title, $r.Status, $r.Message)
        }
        $lines += ''
    }
    $lines += '## Next step'
    $lines += ''
    $lines += 'After applying the fixes you selected (and rebooting if chkdsk or pending-reboot cleanup ran), retry the upgrade. Recommended retry:'
    $lines += ''
    $lines += '1. Disconnect USB devices/printers, use wired network or none.'
    $lines += '2. Uninstall third-party antivirus temporarily.'
    $lines += '3. Run setup.exe from the 25H2 installer and choose "Keep personal files and apps".'
    $lines += '4. If it fails again, re-run this script and read the new Panther logs.'
    $lines += ''
    $reportPath = Join-Path $script:OutputDir ('WindowsUpgradeReport-' + $stamp + '.md')
    Set-Content -LiteralPath $reportPath -Value ($lines -join "`n") -Encoding UTF8
    $jsonPath = Join-Path $script:OutputDir ('WindowsUpgradeFindings-' + $stamp + '.json')
    $json = [pscustomobject]@{
        Generated   = (Get-Date).ToString('o')
        Computer    = $env:COMPUTERNAME
        Mode        = $(if ($Fix) { 'Fix' } else { 'Report' })
        Findings    = $script:Findings
        ErrorCodes  = $script:ObservedCodes
        FixResults  = $script:FixResults
    }
    $json | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    Write-Host ''
    Write-Ok ('Report written to ' + $reportPath)
    Write-Ok ('JSON findings written to ' + $jsonPath)
}

function Show-Summary {
    $counts = @{ Critical = 0; Warning = 0; Info = 0 }
    foreach ($f in $script:Findings) { $counts[$f.Severity] = $counts[$f.Severity] + 1 }
    Write-Section 'Summary'
    Write-Host ('  Critical: {0}   Warning: {1}   Info: {2}' -f $counts['Critical'], $counts['Warning'], $counts['Info'])
}

#endregion Report

#region Main

function Invoke-Main {
    if (-not $OutputDir) {
        if ($env:USERPROFILE) { $OutputDir = Join-Path (Join-Path $env:USERPROFILE 'Desktop') 'WindowsUpgradeReport' }
        elseif ($HOME) { $OutputDir = Join-Path $HOME 'WindowsUpgradeReport' }
        else { $OutputDir = Join-Path (Get-Location) 'WindowsUpgradeReport' }
    }
    $script:OutputDir = $OutputDir
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null }
    $transcript = Join-Path $OutputDir ('session-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
    try { Start-Transcript -Path $transcript -Force | Out-Null } catch { }
    try {
        Write-Host ''
        Write-Host '  Windows Upgrade Troubleshooter' -ForegroundColor White
        Write-Host ('  mode: ' + $(if ($Fix) { 'FIX (max risk ' + $MaxRisk + ')' } else { 'report only' }) + ' | os: ' + [System.Environment]::OSVersion.VersionString) -ForegroundColor DarkGray
        $script:IsAdmin = Test-Admin
        if ($script:OnWindows -and -not $script:IsAdmin) { Write-Warn 'Not elevated: some checks and all fixes need an Administrator PowerShell.' }
        if ($Fix -and -not $LogOnly -and $script:OnWindows -and -not $script:IsAdmin) {
            throw 'Fix mode requires an elevated Administrator PowerShell.'
        }

        if (-not $script:OnWindows -or $LogOnly) {
            if (-not $LogPath) {
                throw 'Log analysis needs -LogPath. Full diagnostics only run on Windows.'
            }
            Write-Section 'Setup log analysis'
            Check-SetupLogs
            Add-CodeFindings
            Show-Summary
            Export-Report
            return
        }

        # Full Windows run
        Save-SetupLogs

        Write-Section 'System'
        Invoke-Safe 'SystemInfo' { Check-SystemInfo }
        Invoke-Safe 'HardwareReadiness' { Check-HardwareReadiness }
        Invoke-Safe 'DiskSpace' { Check-DiskSpace }
        Invoke-Safe 'DiskHealth' { Check-DiskHealth }
        Invoke-Safe 'SystemPartitions' { Check-SystemPartitions }
        Invoke-Safe 'Bcd' { Check-Bcd }
        Invoke-Safe 'MemoryConfig' { Check-MemoryConfig }
        Invoke-Safe 'Bios' { Check-Bios }
        Invoke-Safe 'Language' { Check-Language }

        Write-Section 'Update state'
        Invoke-Safe 'PendingReboot' { Check-PendingReboot }
        Invoke-Safe 'UpdateServices' { Check-UpdateServices }
        Invoke-Safe 'UpgradePolicies' { Check-UpgradePolicies }
        Invoke-Safe 'SetupProcesses' { Check-SetupProcesses }
        Invoke-Safe 'UpgradeLeftovers' { Check-UpgradeLeftovers }

        Write-Section 'Security and software'
        Invoke-Safe 'Antivirus' { Check-Antivirus }
        Invoke-Safe 'BitLocker' { Check-BitLocker }
        Invoke-Safe 'KnownBlockers' { Check-KnownBlockers }
        Invoke-Safe 'UsbDevices' { Check-UsbDevices }

        Write-Section 'Setup logs and history'
        Invoke-Safe 'SetupLogs' { Check-SetupLogs }
        Invoke-Safe 'UpdateHistory' { Check-UpdateHistory }
        Add-CodeFindings

        if (-not $SkipSlowChecks) {
            Write-Section 'Deep checks (slow)'
            Invoke-Safe 'ComponentStore' { Check-ComponentStore }
            Invoke-Safe 'SystemFiles' { Check-SystemFiles }
        }
        else {
            Write-Info 'Slow checks skipped (-SkipSlowChecks).'
        }

        Show-Summary

        if ($Fix) {
            Write-Section 'Fixes'
            Invoke-FixPlan
        }
        else {
            Write-Section 'Suggested fixes'
            Show-FixPlan
        }

        Export-Report
    }
    finally {
        try { Stop-Transcript | Out-Null } catch { }
    }
}

#endregion Main

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-Main
    }
    catch {
        Write-Host ('FATAL: ' + $_.Exception.Message) -ForegroundColor Red
        exit 1
    }
}
