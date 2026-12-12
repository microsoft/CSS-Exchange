# Reset-ExchangeAspNetKeys

Download the latest release: [Reset-ExchangeAspNetKeys.ps1](https://github.com/microsoft/CSS-Exchange/releases/latest/download/Reset-ExchangeAspNetKeys.ps1)

The `Reset-ExchangeAspNetKeys.ps1` script replaces the ASP.NET keys that the Exchange Server web applications use to protect data such as ViewState. Use it if these keys may have been exposed, for example after a vulnerability that allowed reading the registry or files of an Exchange server was fixed.

!!! warning "Note"

      Replacing the keys does not remove an attacker who already has access to a server. If you suspect that a server was compromised, investigate it as well.

## How Exchange Server stores these keys

- The Exchange web applications (Outlook on the web, EWS, ActiveSync, Autodiscover, OAB, MAPI, RPC, PowerShell and the front-end proxies) run as `LocalSystem` and use `machineKey` with `AutoGenerate,IsolateApps`. ASP.NET derives each application's key from one machine-wide key that it stores in the LSA secret `L$ASP.NETAutoGenKeysV44.0.30319.0`. This key never changes by itself, not even with Exchange cumulative or security updates.
- Depending on the Exchange version and update, some Exchange web applications use ASP.NET Data Protection keys instead. They are stored as files in `%windir%\System32\config\systemprofile\AppData\Local\ASP.NET\DataProtection-Keys`.

The script replaces both in one IIS outage. It does not write keys to `web.config`.

## What the script does

1. Lists how every IIS application stores its keys. An application belongs to Exchange if it is on the `Exchange Back End` site or its files are in the Exchange installation folder; applications in an Exchange application pool (`MSExchange*`) are also listed as Exchange applications, but their explicit keys are not changed. The script stops without changing anything if:
    - IIS is not running,
    - an Exchange application has explicit keys in `web.config` (use `-ResetExplicitKeys` to set them back to `AutoGenerate,IsolateApps`; explicit keys of other applications are never changed),
    - a non-Exchange application, or an application with an unknown data protector type, uses Data Protection and may share the key folder,
    - Data Protection keys may be stored somewhere else (registry key store or a custom `aspnet:dataProtectionStartupType`),
    - the Data Protection key folder contains XML files that are not named like key files (Data Protection reads them as keys),
    - an existing backup or state folder can be accessed by accounts other than SYSTEM and Administrators.
1. With `-BackupOldKeys`, saves the old keys in a new folder that only SYSTEM and Administrators can read.
1. Stops the Managed Availability services (`MSExchangeHM`, `MSExchangeHMRecovery`) so that their recovery actions do not start IIS during the change, stops IIS, deletes the machine-wide key and the Data Protection key files, and starts IIS and Managed Availability again. They are started again even if a step fails; if they cannot be started, the script fails with exit code 1.
1. Opens the Exchange health check pages, restarts IIS again if a worker process started before the keys were deleted, recycles the application pools and checks that a new machine-wide key was created and stays the same.

Non-Exchange applications that run as `LocalSystem` with `AutoGenerate` use the same machine-wide key. The script lists them as a warning; their key is replaced too.

A new Data Protection key is created the first time an Exchange application needs one. Run the script with `-Check` afterwards: it reads every XML file in the key folder as Data Protection does, applies revocations, reports the id of a complete, unexpired new key record, and fails if a key that existed before the reset is present again or a file in the folder cannot be read.

## Requirements

- Run the script on each Exchange Mailbox server, one server at a time, in 64-bit Windows PowerShell as Administrator. The Exchange Management Shell is not required.
- Take the server out of client traffic before you run the script. All Exchange web protocols are unavailable while IIS is stopped. Users may need to sign in again.
- The script asks for confirmation before it changes anything. For an unattended run, add `-Confirm:$false`.
- If the script updates itself to a newer version, it stops after the update with exit code 3 without changing anything. Run it again. Only a signed release replaces the script; `-Check` never updates it.
- On servers without internet access the version check fails and the script continues. Add `-SkipVersionCheck` to skip it.
- If you run the script with a different `-BackupPath` or `-StatePath` that already exists, that folder must be accessible only to SYSTEM and Administrators. `-Check` ignores the record of the last reset, and fails, if others can change it.
- If a run is interrupted (for example with Ctrl+C), Windows may end it with its own exit code instead of 1. Make sure IIS and the Managed Availability services are running (`iisreset /start`, `Start-Service MSExchangeHM, MSExchangeHMRecovery`), then run `-Check`: it returns 1 for a recorded reset that did not complete, and it warns if Managed Availability is not running. Then run the reset again. A run stopped before the start record was written has not changed active keys, `web.config` or IIS (a backup may already exist); `-Check` then reports the previous record or none. An interrupted restore is not recorded; run the restore again.
- The script writes a debug log to the current folder, also with `-WhatIf` and `-Check`. The log contains the configuration, key fingerprints and key ids, not the keys. Access is restricted to SYSTEM and Administrators right after the log is created (its first line, a start time, is written before that); if the script is not run as administrator, this may fail.

## How To Run

Check how the keys are stored:

```powershell
.\Reset-ExchangeAspNetKeys.ps1 -Check
```

Replace the keys:

```powershell
.\Reset-ExchangeAspNetKeys.ps1
```

Replace the keys, reset explicit keys in `web.config` and keep a backup of the old keys:

```powershell
.\Reset-ExchangeAspNetKeys.ps1 -ResetExplicitKeys -BackupOldKeys
```

Restore the old keys from a backup (they become valid again; use this only to roll back):

```powershell
.\Reset-ExchangeAspNetKeys.ps1 -RestoreFromBackup "C:\ExchangeAspNetKeys\Backup\ExchangeAspNetKeys-EX01-20261211-112136"
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done and verified, or `-Check` found nothing to report. |
| 1 | Failed, or the run was interrupted after keys or `web.config` files may have been changed. `-Check` also returns 1 when the last reset did not complete successfully. The output names the reason. |
| 2 | Done, but a new key has not been created yet. Confirm later with `-Check`. |
| 3 | Stopped before any change (including a declined confirmation or a script update), or `-Check` found something that would stop a reset of the recorded scope (explicit keys, a shared key folder or unexpected files in it). Without a recorded reset these are only reported as warnings. |
| 4 | `-Check` found no record of a reset on this server, so nothing was verified. |

## Parameters

Parameter | Description
----------|------------
Scope | Which keys to replace: `All` (default), `MachineKey` or `DataProtection`.
BackupOldKeys | Saves the old keys so that `-RestoreFromBackup` can bring them back. Off by default. Delete the backup folder once you no longer need it.
ResetExplicitKeys | Sets explicit `validationKey`/`decryptionKey` values in the `web.config` files of Exchange applications back to `AutoGenerate,IsolateApps`. A copy of every changed `web.config` is always saved in a new folder under `-BackupPath`. These copies contain the old explicit keys; delete the folder once Exchange works. The machine-wide key and the Data Protection keys are saved only with `-BackupOldKeys`. `-RestoreFromBackup` does not undo this change; copy the saved files back if needed.
BackupPath | Parent folder for backups. Default: `<SystemDrive>\ExchangeAspNetKeys\Backup`.
StatePath | Folder for the record of the last reset, used by `-Check`. Default: `<SystemDrive>\ExchangeAspNetKeys\State`.
Check | Reports how the keys are stored and whether the last reset completed. Makes no changes and never updates the script; a newer version is only reported.
RestoreFromBackup | Backup folder created with `-BackupOldKeys`. Restores the old keys and restarts IIS. The folder and its files must be accessible only to SYSTEM and Administrators.
ScriptUpdateOnly | Only updates the script without performing any other actions.
SkipVersionCheck | Skips the automatic version check and script update.

## After an Exchange update

Exchange cumulative updates and security updates replace the Exchange `web.config` files. Because the script keeps `AutoGenerate,IsolateApps` and replaces the machine-wide key itself, an update does not bring the old key back. Run `-Check` after an update; it reports explicit keys if any were added.
