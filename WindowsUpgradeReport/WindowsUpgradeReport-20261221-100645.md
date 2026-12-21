# Windows Upgrade Troubleshooter Report

- Generated: 2026-12-21 10:06:45
- Computer: I2J61-0237
- PowerShell: 5.1.22621.7649 on Microsoft Windows NT 10.0.22631.0
- Elevated: True
- Mode: Report only

## Summary

| Severity | Count |
|---|---|
| Critical | 0 |
| Warning | 8 |
| Info | 33 |

## Findings

### [Warning] Third-party antivirus present: Cortex XDR™ Advanced Endpoint Protection  (AV-THIRD-PARTY)

- Area: Antivirus
- Detail: Third-party AV/filter drivers are one of the most common causes of late-stage upgrade failures.
- Advice: Update it to the latest version first. If the upgrade still fails, uninstall it temporarily (Windows Defender takes over), retry, then reinstall.
- Suggested fixes: UninstallBlockingSoftware (Risky)

### [Warning] 0x80004005  (x63)  (CODE-0x80004005)

- Area: Error codes
- Detail: Generic failure. With upgrades it usually means a driver, antivirus, or a bad ISO. Seen in: setup logs, WindowsUpdateClient 2026-12-11, WindowsUpdateClient 2026-12-07, WindowsUpdateClient 2026-12-04, WindowsUpdateClient 2026-12-03, WindowsUpdateClient 2026-12-01, WindowsUpdateClient 2026-11-30, WindowsUpdateClient 2026-11-27. Last line: 2026-12-18 00:02:51, Error                 SP     Operation failed: Update Boot Code. Error: 0x80004005[gle=0x000000b7]
- Advice: Check setuperr.log for the operation that failed, remove AV, re-download the ISO.

### [Warning] 0x80070490  (x3)  (CODE-0x80070490)

- Area: Error codes
- Detail: Element not found - a component or driver entry referenced during migration is missing. Seen in: setup logs. Last line: 2026-12-17 20:38:48, Error                        CProgressHandler::OnExpanderProgress(643): Result = 0x80070490
- Advice: Run SFC + DISM, remove recently uninstalled drivers/software leftovers, retry.
- Suggested fixes: SfcScan (Safe), DismRestoreHealth (Safe)

### [Warning] 0x80073D02  (x2)  (CODE-0x80073D02)

- Area: Error codes
- Detail: One or more apps were being updated when setup tried to migrate them. Seen in: WindowsUpdateClient 2026-12-06. Last line: Installation Failure: Windows failed to install the following update with error 0x80073D02: 9P8K5G2MWW6Z-AppUp.IntelArcSoftware.
- Advice: Finish pending Store app updates, reboot, retry.

### [Warning] Driver names mentioned near errors  (LOG-DRIVERS)

- Area: Setup logs
- Detail: pagefile.sys
- Advice: The drivers the failing phase names are the prime suspects. The Risky fix can quarantine matching OEM driver packages.
- Suggested fixes: QuarantineProblemDriver (Risky)

### [Warning] A reboot is pending  (PENDING-REBOOT)

- Area: Pending reboot
- Detail: Pending file rename operations
- Advice: Reboot first and re-check. Only clear these flags if a reboot does not clear them (stuck state).
- Suggested fixes: ClearPendingReboot (Moderate)

### [Warning] Leftovers from an earlier upgrade attempt  (UPGRADE-LEFTOVERS)

- Area: Disk space
- Detail: C:\$WINDOWS.~BT (50.1 GB)
- Advice: They waste space. They are removed by the CleanupSpace fix after the setup logs are saved. Windows.old is kept (it holds your old files).
- Suggested fixes: CleanupSpace (Safe)

### [Warning] Windows Update services are not in a normal state  (WU-SERVICES)

- Area: Windows Update
- Detail: wuauserv is Stopped; bits is Stopped
- Advice: Reset the services to their default startup type and restart them.
- Suggested fixes: ResetWuServices (Safe)

### [Info] BIOS/firmware: Dell Inc. 1.36.0  (BIOS)

- Area: Firmware

### [Info] BitLocker is ON (recovery password present)  (BITLOCKER)

- Area: BitLocker
- Advice: Make sure you have the recovery key saved. Suspending BitLocker for the upgrade is recommended.
- Suggested fixes: SuspendBitlocker (Moderate)

### [Info] Component store is healthy.  (CBS-HEALTH-OK)

- Area: Component store

### [Info] 0x80000002  (x1)  (CODE-0x80000002)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x80000003  (x18)  (CODE-0x80000003)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x8000000A  (x12)  (CODE-0x8000000A)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x80070001  (x2)  (CODE-0x80070001)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x80070002  (x1)  (CODE-0x80070002)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x80070032  (x3)  (CODE-0x80070032)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x80070057  (x1)  (CODE-0x80070057)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x800704C7  (x8)  (CODE-0x800704C7)

- Area: Error codes
- Detail: Unrecognized code. Seen in: WindowsUpdateClient 2026-12-17, WindowsUpdateClient 2026-12-09, WindowsUpdateClient 2026-12-08, WindowsUpdateClient 2026-12-07, WindowsUpdateClient 2026-12-03, WindowsUpdateClient 2026-11-30, WindowsUpdateClient 2026-11-26.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x800704D3  (x2)  (CODE-0x800704D3)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x800705B4  (x8)  (CODE-0x800705B4)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x800705BB  (x4)  (CODE-0x800705BB)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0x80242016  (x7)  (CODE-0x80242016)

- Area: Error codes
- Detail: Unrecognized code. Seen in: WindowsUpdateClient 2026-12-11, WindowsUpdateClient 2026-12-07, WindowsUpdateClient 2026-12-05, WindowsUpdateClient 2026-12-03, WindowsUpdateClient 2026-12-01, WindowsUpdateClient 2026-11-27.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0xC1800104  (x1)  (CODE-0xC1800104)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0xC1900108  (x6)  (CODE-0xC1900108)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0xC1900130  (x1)  (CODE-0xC1900130)

- Area: Error codes
- Detail: Unrecognized code. Seen in: WindowsUpdateClient 2026-12-16.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] 0xC5C5B24A  (x2)  (CODE-0xC5C5B24A)

- Area: Error codes
- Detail: Unrecognized code. Seen in: setup logs.
- Advice: Search this code on learn.microsoft.com or aka.ms/windowsupgradehelp, and check the Error lines around it in the setup logs.

### [Info] Disk and volume health look OK.  (DISK-HEALTH-OK)

- Area: Disk health

### [Info] Disk space OK: 63.1 GB free on C:  (DISK-SPACE-OK)

- Area: Disk space
- Detail: Free 63.1 GB of 471.6 GB.

### [Info] Hardware readiness looks OK  (HW-READINESS-OK)

- Area: Hardware
- Detail: RAM 31.7 GB; CPU 12th Gen Intel(R) Core(TM) i5-1245U; 10 cores; TPM 2.0 enabled; UEFI/GPT boot; Secure Boot ON
- Advice: Verify the CPU is on the supported list for 24H2/25H2 if setup still refuses.

### [Info] No well-known upgrade blockers found in installed software.  (KNOWN-BLOCKERS-OK)

- Area: Software

### [Info] Language configuration  (LANG)

- Area: Language
- Detail: System locale: en-US; UI language: en-US; languages: en-US

### [Info] Last error lines from the setup logs  (LOG-LAST-ERRORS)

- Area: Setup logs
- Detail: 2026-12-21 09:14:00, Error      [0x0803b6] MIG        Can't retrieve group information for user NT SERVICE\MSSQLFDLauncher$SQLEXPRESS. NetUserGetLocalGroups failed 0x000008AD || 2026-12-21 09:14:00, Info                  MIG        Attempting to add direct mapping for HKCU to 0x80000003, S-1-5-80-997390408-2153310517-3119169589-2253446180-2226563786 || 2026-12-21 09:14:00, Info                  MIG        Attempting to add direct mapping for HKCU\Software\Classes to 0x80000003, S-1-5-80-997390408-2153310517-3119169589-2253446180-2226563786_Classes || 2026-12-21 09:14:14, Warning               SP     SPValidateTrackedContent: exception enumerating pending file rename operations: Win32Exception: The system cannot find the file specified. [0x00000002] || 2026-12-21 09:12:24, Error                 SP     CBootFilesPreserveCheckpoint::Rollback: Failed to read the rollback GUID from file: C:\$WINDOWS.~BT\Sources\Rollback\rollbackinfo.ini. Error: 0x00000002[gle=0x00000002] || 2026-12-21 09:12:24, Error                 SP     CBootFilesPreserveCheckpoint::Rollback: Failed to read the boot manager timeout from file: C:\$WINDOWS.~BT\Sources\Rollback\rollbackinfo.ini. Error: 0x00000002[gle=0x0000... || 2026-12-21 09:13:57, Error                 MOUPG  CSetupHost::ExecuteDiagnosticAnalysis(1912): Result = 0x800705B4 || 2026-12-21 09:13:59, Error      [0x0803b6] MIG        Can't retrieve group information for user NT SERVICE\SQLTELEMETRY$SQLEXPRESS. NetUserGetLocalGroups failed 0x000008AD || 2026-12-21 09:13:59, Error      [0x0803b6] MIG        Can't retrieve group information for user NT SERVICE\MSSQL$SQLEXPRESS. NetUserGetLocalGroups failed 0x000008AD || 2026-12-21 09:14:00, Error      [0x0803b6] MIG        Can't retrieve group information for user NT SERVICE\MSSQLFDLauncher$SQLEXPRESS. NetUserGetLocalGroups failed 0x000008AD

### [Info] Memory: 16 GB @ 3200 MT/s 0A940000802C; 16 GB @ 3200 MT/s 0A940000802C  (RAM-CONFIG)

- Area: Memory
- Detail: If the upgrade error code changes between attempts, memory instability is a prime suspect.
- Advice: Disable XMP/EXPO and overclocking, and run mdsched.exe (or MemTest86) once if failures keep changing codes.

### [Info] Analyzing 4 setup log file(s)  (SETUP-LOGS)

- Area: Setup logs
- Detail: setupact.log, setuperr.log, setupact.log, setuperr.log

### [Info] SFC verify finished with exit code 0 (output could not be classified)  (SFC-VERIFY-UNKNOWN)

- Area: System files
- Advice: Run "sfc /scannow" if system file corruption is suspected.

### [Info] Windows 23H2 - build 22631.7711 - Enterprise - AMD64  (SYS-INFO)

- Area: System
- Detail: Windows 10 Enterprise

### [Info] EFI system partition: 500 MB  (SYS-PART-EFI-OK)

- Area: System partitions

### [Info] Recovery partition present.  (SYS-PART-WINRE-OK)

- Area: System partitions

### [Info] No upgrade-blocking policies found.  (UPGRADE-POLICY-OK)

- Area: Policies

### [Info] No USB storage attached.  (USB-DEVICES-OK)

- Area: Devices

## Error codes observed

- 0x00000000 x1 (setup logs)
- 0x00000002 x52 (setup logs)
- 0x00000005 x1 (setup logs)
- 0x0000000F x2 (setup logs)
- 0x0000007B x1 (setup logs)
- 0x000000B7 x2 (setup logs)
- 0x000000CB x1 (setup logs)
- 0x000003E6 x5 (setup logs)
- 0x000006FD x12 (setup logs)
- 0x00000804 x2 (setup logs)
- 0x000008AD x36 (setup logs)
- 0x1DD8E2B0 x1 (setup logs)
- 0x1DD90F0B x1 (setup logs)
- 0x80000002 x1 (setup logs)
- 0x80000003 x18 (setup logs)
- 0x8000000A x12 (setup logs)
- 0x80004005 x63 (setup logs, WindowsUpdateClient 2026-12-11, WindowsUpdateClient 2026-12-07, WindowsUpdateClient 2026-12-04, WindowsUpdateClient 2026-12-03, WindowsUpdateClient 2026-12-01, WindowsUpdateClient 2026-11-30, WindowsUpdateClient 2026-11-27)
- 0x80070001 x2 (setup logs)
- 0x80070002 x1 (setup logs)
- 0x80070032 x3 (setup logs)
- 0x80070057 x1 (setup logs)
- 0x80070490 x3 (setup logs)
- 0x800704C7 x8 (WindowsUpdateClient 2026-12-17, WindowsUpdateClient 2026-12-09, WindowsUpdateClient 2026-12-08, WindowsUpdateClient 2026-12-07, WindowsUpdateClient 2026-12-03, WindowsUpdateClient 2026-11-30, WindowsUpdateClient 2026-11-26)
- 0x800704D3 x2 (setup logs)
- 0x800705B4 x8 (setup logs)
- 0x800705BB x4 (setup logs)
- 0x80073D02 x2 (WindowsUpdateClient 2026-12-06)
- 0x80242016 x7 (WindowsUpdateClient 2026-12-11, WindowsUpdateClient 2026-12-07, WindowsUpdateClient 2026-12-05, WindowsUpdateClient 2026-12-03, WindowsUpdateClient 2026-12-01, WindowsUpdateClient 2026-11-27)
- 0xC1800104 x1 (setup logs)
- 0xC1900108 x6 (setup logs)
- 0xC1900130 x1 (WindowsUpdateClient 2026-12-16)
- 0xC5C5B24A x2 (setup logs)

## Next step

After applying the fixes you selected (and rebooting if chkdsk or pending-reboot cleanup ran), retry the upgrade. Recommended retry:

1. Disconnect USB devices/printers, use wired network or none.
2. Uninstall third-party antivirus temporarily.
3. Run setup.exe from the 25H2 installer and choose "Keep personal files and apps".
4. If it fails again, re-run this script and read the new Panther logs.

