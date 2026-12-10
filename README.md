# IIS Compromise Triage: NemesIIS (CVE-2026-142748) and iis2bleed (CVE-2026-145705)

A single PowerShell script that you run **on a suspect IIS server, offline**. It answers one question:

> Was this server only probed, was it exploited (attacker code ran), or is it fully compromised and in need of a rebuild?

The script is **read-only**. It changes nothing on the host. It reads IIS configuration, IIS and HTTPERR logs, event logs, the registry and files, and it writes a report folder.

## Background

On December 8, 2026, Microsoft released fixes for two IIS/ASP.NET vulnerabilities:

| CVE | Name | Severity | Impact |
|---|---|---|---|
| CVE-2026-142748 | NemesIIS | Critical, CVSS 9.8, **actively exploited** | Unauthenticated RCE through ASP.NET dynamic compilation, running as the app pool identity |
| CVE-2026-145705 | iis2bleed | Important, CVSS 7.5 | HTTP.sys memory disclosure, which can leak machineKeys and credentials and leaves no trace on disk |

Attackers seen in the wild have run check commands (`whoami`, `hostname`, `ver`), hunted for secrets (`findstr` for `machineKey` and `connectionString`), escalated with GodPotato and PrintSpoofer, deployed cryptominers and webshells, and stolen machineKeys in memory on RD Web and RD Gateway hosts.

Sources:
- [MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [MSRC: CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Microsoft: upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [.NET Framework December 2026 cumulative update](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)
- [Huntress: NemesIIS exploitation write-up](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) and [IOC list](https://github.com/huntresslabs/threat-intel)

## Files

| File | Purpose |
|---|---|
| `Invoke-IISCompromiseTriage.ps1` | The triage script |
| `NemesIIS-IOCs.csv` | IOC list in Huntress's `type,data,info` format: hashes, IPs, domains, file names and paths. Keep it next to the script. |
| `Invoke-MachineKeyRotation.ps1` | Finds and rotates every ASP.NET machineKey on a server, with backups and a dry-run mode. See [Rotating machineKeys](#rotating-machinekeys). |

## Usage

Copy both files to the server, for example to `C:\scripts`. Open an **elevated** Windows PowerShell 5.1 prompt and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-IISCompromiseTriage.ps1 -Since 2026-11-01 -OutputPath E:\triage
```

Set `-Since` to a date before the server could first have been exposed. Write the output to removable media or a share, not to the suspect server's own disk if you can avoid it. Then zip the output folder for review.

When the script starts, it confirms that the IOC list loaded:

```
IOC file: C:\scripts\NemesIIS-IOCs.csv (17 hashes, 11 IPs, 4 domains, 15 file names, 3 paths)
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Since` | 30 days ago | Start of the window to examine |
| `-OutputPath` | `.\IIS-Triage-<host>-<timestamp>` | Folder for the report |
| `-IocFile` | `NemesIIS-IOCs.csv` beside the script | IOC list. Drop in newer Huntress lists as they are published. |
| `-LogPath` | none | Extra IIS log folders, for example logs copied off another server for offline review |
| `-SkipLogs` | off | Skip the IIS and HTTPERR log scan, for the fastest run |
| `-MaxContentScanKB` | 2048 | Largest web-root file whose content is scanned |

## What it checks

1. **Patch state:** the .NET Framework KBs for NemesIIS and the OS KBs for iis2bleed, per Server version. Server 2012 and 2012 R2 are flagged as unpatchable.
2. **IIS config:**
   - App pool identities, with LocalSystem flagged.
   - Non-Microsoft native modules.
   - Web roots and machineKeys.
   - RD Web, RD Gateway and Essentials Remote Web Access apps, where machineKey theft happens in memory.
3. **Web roots:** webshell content, files new or changed since `-Since`, and IOC names and hashes.
4. **Temporary ASP.NET Files:** each compiled payload DLL is mapped back to its source page through the `.compiled` files. A payload compiled from the `aspnet_webadmin` / `ASP.NETWebAdminFiles` carrier page means exploit code ran.
5. **IIS logs:**
   - The NemesIIS exploit fingerprint, from Microsoft's WAF rule and the public exploit's injected VB code and traversal path.
   - Each successful (2xx) exploit request is reported with its time (UTC) and source IP, and classed as command execution or a marker/echo check.
   - Requests from IOC IPs.
6. **HTTPERR logs:** spikes of malformed requests, which fit iis2bleed probing.
7. **Process creation (4688 / Sysmon 1):**
   - Children of `w3wp.exe`.
   - The `C:\Windows\Temp\o_xxxxxx.txt` loader, `findstr` secret hunting, and `set /a` checks.
   - LSASS dumping and escalation tools.
   - `vbc.exe` compile counts by hour.
   - 4663 reads of the carrier page.
   - Sysmon network and DNS events matched against the IOCs.
8. **Running state:** current `w3wp` children, tools and miners, live connections and the DNS cache matched against the IOCs.
9. **Persistence:** new users and admins, services, scheduled tasks, Run keys, Winlogon, IFEO and WMI.
10. **Defender and logging:**
    - Detections and configuration changes.
    - Exclusions, read from both `Get-MpPreference` and the registry. The miner's `C:\ProgramData\netsvc` exclusion is flagged.
    - Cleared event logs.
    - Suspicious PowerShell script blocks.
11. **Staging folders:** tools dropped since `-Since`, matched against IOC hashes and names. Also the `o_*.txt` and `KB<digits>.tmp` command-output files, with their contents quoted.

## Verdicts

| Verdict | Meaning | Typical action |
|---|---|---|
| **COMPROMISED** | Post-exploitation found: escalation tools, persistence, secret hunting, IOC hits, a new admin, log clearing | Rebuild from clean media. Rotate all credentials. If the server is a DC, treat the domain as at risk. |
| **EXPLOITED** | Exploit code ran, but only payloads and check commands such as `echo … & whoami & hostname & ver` | Confirm with your EDR's process tree. If nothing more ran: patch, remove internet exposure, rotate machineKeys and app secrets, and record as contained. Otherwise rebuild. |
| **SUSPICIOUS** | HIGH findings that need a person to review them | Review each finding |
| **PROBED** | Exploit attempts were rejected, with no sign they ran | Patch, and rotate secrets if the server was unpatched (iis2bleed) |
| **NO INDICATORS** | Nothing found | Check the blind spots before you trust this |

## Output

The output folder contains:
- `SUMMARY.txt`: the verdict, the findings by severity, and the **blind spots**.
- One CSV per check, for example `findings.csv`, `iislog_hits.csv`, `nemesiis_compiled_payloads.csv`, `processes_now.csv` and `netconnections_now.csv`.

The CSVs are UTF-8, so the exploit's Unicode characters come through intact.

## Rotating machineKeys

NemesIIS attackers hunt for machineKeys, and iis2bleed can leak them from memory. A stolen machineKey lets an attacker forge login cookies and ViewState, which can lead back to code execution. So rotate the keys on every server that was exposed.

**Patch and confirm the server is clean first.** Rotating on a server that is still vulnerable, or still compromised, just gives the attacker the new key.

```powershell
# 1. Dry run: lists every key it would rotate and changes nothing
powershell -ExecutionPolicy Bypass -File .\Invoke-MachineKeyRotation.ps1 -WhatIf

# 2. Rotate (elevated), with backups to removable media
powershell -ExecutionPolicy Bypass -File .\Invoke-MachineKeyRotation.ps1 -BackupPath E:\mk-backup
```

What it does:

1. **Finds config files.** It looks in:
   - Every IIS virtual directory, read from `applicationHost.config`.
   - `C:\inetpub`, RD Web (`C:\Windows\Web\RDWeb`) and the Essentials Remote Web Access apps.
   - The .NET Framework root `web.config` and `machine.config`, 32- and 64-bit.
   - Any folders you add with `-Path`.
2. **Rotates explicit keys.** Each hex `validationKey` and `decryptionKey` is replaced with a new random key of the same length. The algorithms are left as they are.
   - Apps on the server that shared a key still share the new one.
   - Only the keys change in the file. Formatting, comments and encoding stay the same.
   - The result is checked to be valid XML. If it isn't, the original is restored.
3. **Rotates auto-generated keys.** These are used when a key is set to `AutoGenerate` or there is no `<machineKey>` at all, which is the default. The script deletes the stored `AutoGenKey*` registry values, in HKLM `...\ASP.NET\<ver>\AutoGenKeys\<SID>` and in the app pool profile hives, so ASP.NET makes new ones.
4. **Recycles every started app pool,** so the new keys take effect.

| Parameter | Description |
|---|---|
| `-WhatIf` | Dry run. Doesn't need elevation, but then misses whatever it can't read. |
| `-BackupPath` | Backups and `rotation_report.csv`. Default: `.\MachineKeyBackup-<host>-<timestamp>` |
| `-Path` / `-OnlyPath` | Add folders to scan. With `-OnlyPath`, scan only those folders, for example to rotate one app. |
| `-ExcludePath` | Regex of paths to leave alone |
| `-SkipConfigFiles` / `-SkipAutoGenerated` | Rotate only one kind of key |
| `-NoRecycle` | Don't recycle the pools. The keys then take effect at the next recycle. |

Things to know:
- **Everyone is signed out** of the affected apps, including RD Web, Remote Web Access and OWA. Old forms-auth cookies, ViewState and anti-forgery tokens stop working. Run it out of hours.
- **Backups contain the old keys.** Delete them once the apps are confirmed working.
- **Some keys are skipped and reported** for you to rotate another way:
  - SharePoint: run `Update-SPMachineKey`.
  - Exchange: follow Microsoft's Exchange machineKey guidance.
  - Encrypted `<machineKey>` sections: decrypt with `aspnet_regiis -pdf`, run the script again, then re-encrypt.
- **Web farms:** every node needs the same key. Rotate on one node, then copy its `<machineKey>` element to the other nodes.
- **The machineKey is only one secret.** Also rotate connection strings, API keys and app pool account passwords found in the same config files.

## Limits

- **A clean result is not proof of a clean host.** Read the "Blind spots" section of `SUMMARY.txt`. If process-creation auditing (4688 with command lines) or Sysmon was off, the script cannot see what `w3wp.exe` started. Your EDR's telemetry is the better evidence in that case.
- **iis2bleed leaves nothing on disk.** If a server was unpatched and reachable, rotate its machineKeys, connection strings and app pool passwords even when it was only probed.
- **Patching does not remove an existing compromise** or make stolen credentials invalid.
- **AV and EDR may flag the script**, because it contains attack-tool names and patterns to search for. If it is blocked, allow-list it temporarily rather than changing it.
- The IOC list is a snapshot. Check [huntresslabs/threat-intel](https://github.com/huntresslabs/threat-intel) for newer versions and replace `NemesIIS-IOCs.csv`.

## Recommended follow-up whatever the verdict

- Install the December 8, 2026 .NET Framework **and** Windows security updates. Each covers a different CVE.
- Remove internet exposure of IIS that isn't needed.
- Enable process-creation auditing with command lines, enlarge the Security log, and consider Sysmon.
- Rotate ASP.NET machineKeys with `Invoke-MachineKeyRotation.ps1`, and rotate the application credentials.

## Disclaimer

Provided as-is, with no warranty. This is a triage aid and does not replace a professional incident-response investigation. IOC data is credited to Huntress and Microsoft.
