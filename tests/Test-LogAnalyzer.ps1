#requires -Version 5.1
# Unit tests for the pure parts of Repair-WindowsUpgrade.ps1.
# Runs anywhere PowerShell runs:  pwsh ./tests/Test-LogAnalyzer.ps1

$ErrorActionPreference = 'Stop'
$script:Failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Host ('PASS  ' + $Message) -ForegroundColor Green
    }
    else {
        Write-Host ('FAIL  ' + $Message) -ForegroundColor Red
        $script:Failed++
    }
}

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Repair-WindowsUpgrade.ps1')

# --- log analyzer ---------------------------------------------------------
$fixtures = Join-Path $PSScriptRoot 'fixtures'
$result = Get-SetupLogFindings -Paths @(
    (Join-Path $fixtures 'setuperr.log'),
    (Join-Path $fixtures 'setupact.log')
)

Assert-True ($result.Files.Count -eq 2) 'reads both log files'
Assert-True ($result.Codes.ContainsKey('0x800F0922')) 'extracts 0x800F0922 from setuperr.log'
Assert-True ($result.Codes.ContainsKey('0xC1900101')) 'extracts 0xC1900101'
Assert-True ($result.Codes.ContainsKey('0x80070005')) 'extracts 0x80070005'
Assert-True ($result.Codes['0x800F0922']['Count'] -eq 1) 'counts repeated codes'
Assert-True ($result.SubCodes.ContainsKey('0x20017')) 'extracts the 0x20017 phase subcode'
Assert-True ($result.Drivers.ContainsKey('mydumbdriver.sys')) 'extracts the failing driver name'
Assert-True (-not $result.Drivers.ContainsKey('pagefile.sys')) 'ignores non-driver .sys files like pagefile.sys'
Assert-True ($result.AvMentions.ContainsKey('kaspersky')) 'detects the antivirus mention'
Assert-True ($result.PatternHits.ContainsKey('BCD-CLONE')) 'detects the BCD clone failure pattern'
Assert-True ($result.PatternHits.ContainsKey('BOOT-CODE')) 'detects the boot-code update failure pattern'
Assert-True ($result.LastErrors.Count -gt 0) 'keeps the last error lines'
Assert-True (-not $result.Codes.ContainsKey('0x00000000')) 'does not invent codes'

# A missing file is skipped, not fatal.
$partial = Get-SetupLogFindings -Paths @((Join-Path $fixtures 'does-not-exist.log'))
Assert-True ($partial.Files.Count -eq 0) 'skips missing log files'

# --- finding generation from codes ---------------------------------------
Add-ObservedCode -Code '0xC1900101' -Source 'test' -Count 1 -Sample 'sample line'
Add-ObservedCode -Code '0x0000DEAD' -Source 'test' -Count 1
Add-CodeFindings

$codeFinding = @($script:Findings | Where-Object { $_.Id -eq 'CODE-0xC1900101' })
Assert-True ($codeFinding.Count -eq 1) 'known code produces exactly one finding'
Assert-True ($codeFinding[0].Severity -eq 'Critical') '0xC1900101 is reported as Critical'
Assert-True ($codeFinding[0].FixIds.Count -gt 0) '0xC1900101 suggests fixes'
Assert-True (@($script:Findings | Where-Object { $_.Id -eq 'CODE-0x0000DEAD' }).Count -eq 0) 'noise codes are not reported'

# Findings are deduplicated by id.
$before = $script:Findings.Count
Add-Finding -Id 'DUP-TEST' -Severity 'Info' -Title 'once'
Add-Finding -Id 'DUP-TEST' -Severity 'Info' -Title 'twice'
Assert-True ($script:Findings.Count -eq ($before + 1)) 'duplicate finding ids are ignored'

# --- directory size walker ------------------------------------------------
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('wud-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Set-Content -LiteralPath (Join-Path $tmp 'a.txt') -Value ('x' * 100)
    $target = Join-Path $tmp 'target'
    New-Item -ItemType Directory -Path $target | Out-Null
    Set-Content -LiteralPath (Join-Path $target 'big.bin') -Value ('y' * 5000)
    $linked = $false
    try {
        New-Item -ItemType SymbolicLink -Path (Join-Path $tmp 'loop') -Target $target -ErrorAction Stop | Out-Null
        $linked = $true
    }
    catch { }
    $size = Get-DirSize $tmp
    Assert-True ($size -ge 5100) 'Get-DirSize counts file bytes'
    if ($linked) {
        Assert-True ($size -lt 10000) 'Get-DirSize does not follow directory links'
    }
    else {
        Write-Host 'SKIP  symlink test (cannot create symlinks here)' -ForegroundColor DarkYellow
    }
}
finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

# --- unique setup-log file names ------------------------------------------
$n1 = Get-UniqueLogName '/mnt/bt/$WINDOWS.~BT/Sources/Panther/setupact.log'
$n2 = Get-UniqueLogName '/mnt/ws/$WINDOWS.~WS/Sources/Panther/setupact.log'
Assert-True ($n1 -ne $n2) 'log names from different Panther sources do not collide'
Assert-True ($n1 -match 'setupact\.log$') 'log name keeps the original file name'
Assert-True ($n1 -notmatch '[\\/:*?"<>|\$]') 'log name has no characters invalid on Windows'

# --- fix registry sanity --------------------------------------------------
foreach ($fixId in $script:FixRegistry.Keys) {
    $fixDef = $script:FixRegistry[$fixId]
    Assert-True (($fixDef.Risk -in @('Safe', 'Moderate', 'Risky')) -and $fixDef.Title -and ($fixDef.Action -is [scriptblock])) ('fix {0} is well formed' -f $fixId)
}
Assert-True ($script:FixRegistry['BackupBcd'].Risk -eq 'Safe') 'BCD backup is a safe fix'
Assert-True ($script:FixRegistry['RepairBcd'].Risk -eq 'Risky') 'BCD rebuild is a risky fix'

# --- drive letter helper ---------------------------------------------------
$freeLetter = Get-FreeDriveLetter
Assert-True (($freeLetter -match '^[A-Z]$') -and -not (Get-PSDrive -Name $freeLetter -ErrorAction SilentlyContinue)) 'picks a free drive letter'

Write-Host ''
if ($script:Failed -gt 0) {
    Write-Host ($script:Failed.ToString() + ' test(s) FAILED') -ForegroundColor Red
    exit 1
}
Write-Host 'All tests passed.' -ForegroundColor Green
exit 0
