# Windows Upgrade Troubleshooter

`Repair-WindowsUpgrade.ps1` diagnoses why a Windows feature upgrade (for example 23H2 -> 25H2 via the installer) fails, and optionally applies fixes ranked from safe to risky. It pairs setup-log analysis (with a knowledge base of common error codes) with system checks: disk space and health, pending reboots, Windows Update services, antivirus, BitLocker, TPM/Secure Boot/RAM readiness, EFI/recovery partitions, upgrade-blocking policies, known problematic software, USB devices and leftovers from earlier attempts.

## Requirements

- Windows 10/11 with Windows PowerShell 5.1 (default) or PowerShell 7+.
- Administrator rights for some checks and all fixes. Report mode runs unelevated (with fewer checks).
- Log analysis (`-LogPath -LogOnly`) also runs on Linux/macOS with PowerShell 6+.

## Quick start

```powershell
# 1. Report only - changes nothing
.\Repair-WindowsUpgrade.ps1

# 2. Apply the safe fixes (disk cleanup, WU reset, SFC, DISM, chkdsk scan, restore point)
.\Repair-WindowsUpgrade.ps1 -Fix -MaxRisk Safe -Yes

# 3. Include moderate fixes - asks before each one
.\Repair-WindowsUpgrade.ps1 -Fix -MaxRisk Moderate

# 4. Risky fixes, only what you explicitly opt into
.\Repair-WindowsUpgrade.ps1 -Fix -MaxRisk Risky

# 5. After a reboot, retry the upgrade with your installer
.\Repair-WindowsUpgrade.ps1 -Fix -MaxRisk Risky -SetupPath 'D:\setup.exe' -Yes

# 6. Analyze logs copied from the failing machine (works anywhere)
pwsh ./Repair-WindowsUpgrade.ps1 -LogPath ./Panther -LogOnly
```

Useful extras: `-SkipSlowChecks` (skip DISM ScanHealth and SFC verify), `-OutputDir <path>`, `-WhatIf` (show what a fix run would do), `-LogTailLines <n>`.

## Risk levels

| Level | What runs |
|---|---|
| **Safe** | Free disk space and clear upgrade/update caches, restore Windows Update service startup types, reset Windows Update components, `sfc /scannow`, DISM restore-health, read-only volume scan, create a restore point, back up the BCD store |
| **Moderate** | Schedule `chkdsk /f` (offline repair at next boot), component store cleanup, clear stuck pending-reboot flags (registry backup first), remove upgrade-blocking/pinning policies (backup first), suspend BitLocker for 2 reboots |
| **Risky** | Uninstall detected blocking software (AV, vendor utilities), remove suspect OEM driver packages named in the logs (per-driver confirmation), rebuild the EFI boot files with `bcdboot` (typed confirmation, BCD backed up first), remove BCD values that point at missing objects (typed confirmation, backup first), retry the upgrade with your `setup.exe` |

Moderate and Risky fixes ask for confirmation unless `-Yes` is given; Risky fixes also require `-MaxRisk Risky`.

## What it checks

- Windows version/build/edition and whether 25H2 is already there
- Hardware readiness: TPM 2.0, UEFI/GPT, Secure Boot, RAM, system volume size, CPU
- Free space on C: and disk/volume health (SMART wear, read errors)
- Pending reboots (CBS, Windows Update, file renames)
- Windows Update services state
- Third-party antivirus and known upgrade blockers (registry uninstall list)
- BitLocker protection and recovery-key protector presence
- Whether the BCD store can be cloned (the same operation setup fails on at "Update Boot Code"), and which BCD values point at objects that no longer exist
- EFI system partition size (small ESP is a classic `0x800F0922` cause) and recovery partition
- Upgrade-blocking policies (`TargetReleaseVersion`, defer/pause values)
- USB storage attached, upgrade leftovers (`$WINDOWS.~BT`, `$WINDOWS.~WS`, `Windows.old`)
- Setup processes still running
- RAM configuration and BIOS age (memory instability is a prime suspect when the error code keeps changing)
- The setup logs (`setuperr.log`, `setupact.log`, rollback logs) and Windows Update/Setup event history
- Known log patterns that pin a cause even behind a generic code, e.g. BCD clone failures (`c0000034`), `Update Boot Code` failures, pending file-rename interference
- Error-code knowledge base: `0xC1900101` (with `0x...` phase subcodes), `0x80070070`, `0x80070005`, `0x80073712`, `0x800F0922`, `0x800F081F`, `0x800F0831`, `0xC1900208`, `0xC1900209`, `0xC1900200`, `0xC1900204`, `0xC1900201`, `0x80240017`, `0x8007000D`, `0x8007025D`, `0x80070570`, `0x8007001F`, `0x8007002C`, `0x80004005`, `0x80096004`, `0x80073D02`, `0x80070490`, `0x80070003`, `0xC000000F`, `0xE0000100`
- Deep checks (slow, skippable): component store health, SFC verify

## Output

Written to `-OutputDir` (default `Desktop\WindowsUpgradeReport`):

- `WindowsUpgradeReport-<timestamp>.md` - the full report
- `WindowsUpgradeFindings-<timestamp>.json` - machine-readable findings
- `session-<timestamp>.log` - transcript
- `SetupLogs\` - copies of the setup logs (saved before any cleanup fix deletes them)
- `registry-backups\` - `.reg` exports taken before registry changes

## Safety notes

- Report mode is read-only; it only writes the report files above.
- Fix mode requires an elevated shell. Before making changes it recommends a restore point (the Safe fix set includes one).
- Registry changes back up the affected keys first; the Windows Update reset renames (does not delete) the old folders.
- Driver removal is per-driver and confirmed; it never touches inbox drivers.
- Always keep a backup of important data before retrying an upgrade that has failed repeatedly.

## Tests

The log analyzer and fix registry are covered by unit tests that run on any OS:

```powershell
pwsh ./tests/Test-LogAnalyzer.ps1
```

Fixtures live in `tests/fixtures/` (a synthetic Panther log pair with a driver migration failure, AV mention, `0x800F0922` and `0xC1900101-0x20017`).

## Known limits

- Windows-only checks cannot run on non-Windows hosts; only log analysis does.
- The known-blocker software list and driver-name extraction are heuristics - they point at suspects, they do not prove guilt.
- The CPU-supported check is a report, not an authoritative verdict; compare against Microsoft's supported CPU list.
- `0x800F0922` caused by a too-small EFI partition needs a manual partition change; the script only detects and advises.
- The BCD rebuild (`bcdboot`) is a Risky fix: it temporarily assigns a drive letter to the EFI partition if needed (and removes it afterwards), the BitLocker recovery key should be available, and on multi-boot machines it only rebuilds the entry for the running Windows.
