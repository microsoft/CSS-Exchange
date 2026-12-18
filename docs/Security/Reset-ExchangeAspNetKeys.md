# Reset-ExchangeAspNetKeys

Download the latest release: [Reset-ExchangeAspNetKeys.ps1](https://github.com/microsoft/CSS-Exchange/releases/latest/download/Reset-ExchangeAspNetKeys.ps1)

The `Reset-ExchangeAspNetKeys.ps1` script replaces the ASP.NET keys that the Exchange Server web applications use to protect data such as ViewState. Use it if these keys may have been exposed, for example after a vulnerability that allowed reading the registry or files of an Exchange server was fixed.

!!! warning "Note"

      Replacing the keys does not remove an attacker who already has access to a server. If you suspect that a server was compromised, investigate it as well.

## How Exchange Server stores these keys

- The Exchange web applications (Outlook on the web, EWS, ActiveSync, Autodiscover, OAB, MAPI, RPC, PowerShell and the front-end proxies) run as `LocalSystem` and use `machineKey` with `AutoGenerate,IsolateApps`. ASP.NET derives each application's key from one machine-wide key that it stores in the LSA secret `L$ASP.NETAutoGenKeysV44.0.30319.0`.
- Depending on the Exchange version and update, some Exchange web applications use ASP.NET Data Protection keys instead. They are stored as files in `%windir%\System32\config\SystemProfile\AppData\Local\ASP.NET\DataProtection-Keys`.

The script replaces both in one IIS outage. It does not write keys to `web.config`.

## What the script does

1. Lists how every IIS application stores its keys. An application belongs to Exchange if its files are in the Exchange installation folder; the RPC proxy applications of the `Exchange Back End` site, which use the Windows `RpcProxy` folder, are also Exchange applications. Other applications in an Exchange application pool (`MSExchange*`) are listed with Exchange for the machine-wide key, which they share anyway, but their Data Protection use stops the run. The script stops without changing anything if:
    - IIS is not running,
    - an Exchange application has explicit keys in `web.config` (Exchange does not configure them; set them back to `AutoGenerate,IsolateApps` manually, for example in IIS Manager under Machine Key; explicit keys of other applications are not changed),
    - an Exchange application uses `AutoGenerate` but does not run as `LocalSystem` in a 64-bit application pool, so its separate key would not be replaced (the root of the `Exchange Back End` site, which runs in `DefaultAppPool` by default, is the exception),
    - an application uses Data Protection that is not an Exchange application, has an unknown data protector type, or does not run as `LocalSystem` in a 64-bit application pool (its keys may be in the same folder or in another profile),
    - Data Protection keys may be stored somewhere else (registry key store or a custom `aspnet:dataProtectionStartupType`),
    - a non-Exchange application runs as `LocalSystem` in a 64-bit application pool, also in an Exchange application pool or with its own explicit keys; the root of `Default Web Site`, which Exchange setup puts into `MSExchangeOWAAppPool`, is the exception (if it uses Data Protection directly, for example as an ASP.NET Core application, its keys are in the same folder; use `-Scope MachineKey` after checking with its owner),
    - the Data Protection key folder contains XML files that are not named like key files (Data Protection reads them as keys), or files named like key files that are not keys or revocations that can be read (they would be deleted),
    - an existing backup or state folder can be accessed by accounts other than SYSTEM and Administrators, or the path to it contains a link or a folder that other accounts can change.
1. With `-BackupOldKeys`, saves the old keys in a new folder that only SYSTEM and Administrators can read. Both keys are saved and checked, and the backup record is written, before either of them is deleted.
1. Stops the Managed Availability services (`MSExchangeHM`, `MSExchangeHMRecovery`) so that their recovery actions do not start IIS during the change, stops IIS, deletes the machine-wide key and the Data Protection key files, and starts IIS and Managed Availability again. They are started again even if a step fails. `MSExchangeHM` can stay in the starting state for minutes on a busy server; the script waits up to 10 minutes and then only warns if it is still starting. If a service stays stopped after three attempts, or IIS cannot be started, the script fails with exit code 1.
1. Opens the Exchange health check pages (a page whose connection is refused or reset while its application pool starts is requested again for up to 2 minutes; if only the health check page is reset, an HTTP answer from the application itself is accepted). In maintenance mode (ServerWideOffline is Inactive) Exchange refuses health check pages on purpose, so the script opens the applications directly. It then restarts IIS again if a worker process started before the keys were deleted, recycles the application pools and checks that a new machine-wide key was created and stays the same.

If no Exchange application on the server is configured for Data Protection, only the machine-wide key is replaced and the Data Protection key files are left alone; `-Scope DataProtection` then stops without changes. If other applications use Data Protection in that case, the script stops without changes; use `-Scope MachineKey`. The script is written and tested for Exchange Server Subscription Edition. It does not block Exchange 2016 or Exchange 2019, which are out of support, but it is not tested on them and shows a warning when it runs there.

Non-Exchange applications that run as `LocalSystem` with `AutoGenerate` use the same machine-wide key. The script lists them as a warning; their key is replaced too. Processes outside IIS that run as `LocalSystem` and use Data Protection with its default folder share the same key folder; the script cannot detect them.

A new Data Protection key is created the first time an Exchange application needs one, for example when an administrator whose mailbox is on this server signs in to the Exchange admin center (EAC). EAC runs on the server that holds the mailbox, so a sign-in with a mailbox on another server creates the key there. Until then the script and `-Check` return 2 (pending); the old keys are already deleted. `-Check` also fails if the machine-wide key is no longer the key that the reset created. Run the script with `-Check` afterwards: it reads every XML file in the key folder as Data Protection does, applies revocations, reports the id of a complete, unexpired new key record created after the reset, and fails if a key that existed before the reset is present again or the folder contains something that stops Data Protection from loading its keys: a file that cannot be read, a revocation that cannot be processed, or two files with the same key id.

## Requirements

- Run the script on each Exchange Mailbox server, one server at a time, in 64-bit Windows PowerShell (not PowerShell 7) as Administrator. The Exchange Management Shell is not required. The script opens the Exchange health check pages with curl.exe; where it is not available (Windows Server 2016 and earlier), it uses a built-in request that needs .NET Framework 4.7.2 or later, and stops without changes if that cannot be prepared.
- Take the server out of client traffic before you run the script. All Exchange web protocols are unavailable while IIS is stopped. Users may need to sign in again.
- The script asks for confirmation before it changes anything. For an unattended run, add `-Confirm:$false`.
- If the script updates itself to a newer version, it stops after the update with exit code 3 without changing anything. Run it again. Only a signed release replaces the script; `-Check` never updates it.
- On servers without internet access the version check fails and the script continues. Add `-SkipVersionCheck` to skip it.
- If you run the script with a different `-BackupPath` or `-StatePath` that already exists, that folder must be accessible only to SYSTEM and Administrators, and only administrators may be able to change the folders above it. Use a local `-StatePath` on each server: the record names the server that wrote it, and `-Check` does not use a record of another server. The id of the last reset or restore is also kept in the registry (`HKLM\SOFTWARE\Microsoft\CSS-Exchange\Reset-ExchangeAspNetKeys`); `-Check` uses only the record of that run, so run it with the same `-StatePath` as the reset. A record written by an earlier build cannot be matched to a run; run the reset again. `-Check` ignores the record of the last reset, and fails, if others can change it. If `-Check` reports that the record is not valid or cannot be verified (for example a record written by an earlier test build), run the reset again to create a new record.
- If a run is interrupted (for example with Ctrl+C), Windows may end it with its own exit code instead of 1. Make sure IIS and the Managed Availability services are running (`IISReset /start`, `Start-Service MSExchangeHM, MSExchangeHMRecovery`), then run `-Check`: it returns 1 for a recorded reset that did not complete, and it warns if Managed Availability is not running. Then run the reset again. A run stopped before the start record was written has not changed active keys or IIS (a backup may already exist); `-Check` then reports the previous record or none. A restore is recorded before it changes anything; `-Check` then returns 1 until the keys are reset again.
- The script writes a debug log to the current folder, also with `-WhatIf` and `-Check`. The log contains the configuration, key fingerprints and key ids, not the keys. Access is restricted to SYSTEM and Administrators right after the log is created (its first line, a start time, is written before that); if the script is not run as administrator, this may fail. To open the log, use an elevated session, for example Notepad started with Run as administrator; with User Account Control, a normal window gets "You do not have permission to open this file" even for an administrator. To send the log, copy it from an elevated PowerShell window; the copy gets the permissions of the target folder.

## How To Run

Check how the keys are stored:

```powershell
.\Reset-ExchangeAspNetKeys.ps1 -Check
```

Replace the keys:

```powershell
.\Reset-ExchangeAspNetKeys.ps1
```

Replace the keys and keep a backup of the old keys:

```powershell
.\Reset-ExchangeAspNetKeys.ps1 -BackupOldKeys
```

Restore the old keys from a backup (they become valid again; use this only to roll back). A backup is used only if the reset recorded that it saved every key before it deleted any; otherwise (also for a backup from an earlier build of this script) the restore stops and changes nothing. The restore checks the same Data Protection conditions as a reset, also again after IIS has stopped, and refuses a backup folder that contains a link. Afterwards `-Check` returns 1 until you reset the keys again:

```powershell
.\Reset-ExchangeAspNetKeys.ps1 -RestoreFromBackup "C:\ExchangeAspNetKeys\Backup\ExchangeAspNetKeys-EX01-20261211-112136"
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done and verified, or `-Check` found nothing to report. |
| 1 | Failed, or the run was interrupted after keys may have been changed. `-Check` also returns 1 when the last reset did not complete successfully, a restore of old keys was started, or the record is not the record of the last run on this server. The output names the reason. |
| 2 | Done, but the new Data Protection key has not been created yet. This is not an error: the old keys are already deleted and can no longer be used. The new Data Protection key is created the first time an Exchange application needs one; on servers where nobody uses EAC for a while, `-Check` can return 2 for a long time. To confirm the reset sooner, sign in to EAC with an administrator whose mailbox is on this server, then run `-Check`. See [Frequently asked questions](#frequently-asked-questions). |
| 3 | Stopped before any change (including `-WhatIf`, a declined confirmation, a script update or a server without the Mailbox role), or `-Check` found something that would stop a reset of the recorded scope (explicit keys, an Exchange application with a separate key, a shared key folder or unexpected files in it). Without a recorded reset these are only reported as warnings. |
| 4 | `-Check` found no record of a reset on this server, so nothing was verified. |

## Troubleshooting

The last line of every run shows the exit code and the path of the debug log. Only administrators can open the debug log; open it from an elevated session. If the red message above it ends with "Nothing was changed." or "Nothing was restored.", nothing was changed: fix the condition and run the script again. Otherwise run the script with `-Check`; it reports the state of the last run.

### Exit code 3

| Message starts with | What to do |
|---|---|
| `IIS is not running` | Start IIS (`IISReset /start`) and run the script again. |
| `... application(s) have explicit keys in web.config` | Set `validationKey` and `decryptionKey` of the named applications back to `AutoGenerate,IsolateApps` (for example in IIS Manager under Machine Key), then run the script again. |
| `These Exchange applications do not run as LocalSystem in a 64-bit pool` | Restore the supported application pool settings of these applications. |
| `These applications also use ASP.NET Data Protection` or `These non-Exchange applications run as LocalSystem in a 64-bit pool` | Check with the owner of these applications, or run with `-Scope MachineKey`. |
| `A Data Protection key store exists in the registry` or `Applications with a custom aspnet:dataProtectionStartupType` | Find out which application stores keys there. The script only manages the key folder. |
| `The Data Protection key folder contains XML files` or `These files in the Data Protection key folder are named like key files` | Check the files and move them out of the key folder. |
| `The folder '...' exists, but it can be accessed by accounts other than SYSTEM and Administrators` or `The folder '...' is a link` | Use another `-BackupPath` or `-StatePath`, or restrict the folder. |
| `curl.exe was not found` | Install .NET Framework 4.7.2 or later. |
| `The script was updated` | Run the script again. |
| `This is not an Exchange Mailbox server` | Nothing to do on this server. Servers with only the management tools and Edge Transport servers have no Exchange web applications whose keys need to be replaced. |

`-WhatIf` and a declined confirmation also return 3.

### Exit code 1

| Message | What to do |
|---|---|
| `The script needs to be executed in elevated mode` or `Run this script in 64-bit Windows PowerShell` | Start 64-bit Windows PowerShell (not PowerShell 7) as Administrator. Nothing was changed. |
| `Another run of this script is in progress on this server` | Wait for the other run to finish. Nothing was changed. |
| `Reset failed: Services that were running before could not be started again` | Start the services named in the message, then run `-Check`. If it does not return 0 or 2, run the reset again. |
| `Reset failed: IIS did not stop within 180 seconds` | Make sure IIS is running, then run the reset again. |
| `Reset failed: The machine-wide key changed while IIS was stopping` | No key was deleted. Run the script again. |
| `Reset failed: Files that are not complete Data Protection keys appeared in the key folder` | No key was deleted. Check the files named in the message and move them out of the key folder. |
| `Reset failed: ...` (other reasons), `The machine-wide key did not change` or `The machine-wide key changed again after the application pool recycle` | Make sure IIS and Managed Availability are running and nothing else changes the keys, then run the reset again. |
| `No new machine-wide key was created during the run` | Find out why the Exchange web applications did not start (see the warnings above it) before you run the reset again; do not repeat the reset in a loop. |
| `The run was interrupted after keys may have been changed` | Make sure IIS and Managed Availability are running, then run the reset again. |
| From `-Check`: `did not complete successfully`, `is the OLD key again`, `is not the key this reset created`, `was not created during the reset`, `there is no machine-wide key`, `an OLD Data Protection key is present again` or `A restore of old keys from a backup was started` | Run the reset again. |
| `This backup is incomplete` | The reset stopped before it deleted any key, so the old keys were never removed. Run `-Check` to see the current state. |
| `This backup was created by an earlier build of this script` | This build cannot restore it. Nothing was changed. |
| `Reset failed: The key folder contains the same Data Protection key id in more than one file` | No key was deleted. Remove the duplicate file named in the message, then run the reset again. |
| From `-Check`: `A reset or restore was recorded on this server, but its record is not in` | Run `-Check` with the `-StatePath` that the reset used, or run the reset again. |
| From `-Check`: `contains files that cannot be read` | Move the files named in the message out of the key folder, then run the reset again. |

Running the reset again is safe: it deletes the keys that exist and verifies the new ones. `-RestoreFromBackup` makes the old keys valid again; use it only to roll back.

If a problem remains or you think the script caused it, email ExToolsFeedback@microsoft.com and include the debug log named at the end of the output.

`MSExchangeHM` can take several minutes to start on a busy server. If it is still starting after 10 minutes, the script only warns and continues.

### Information to collect

- The screen output of the run and of `-Check`.
- The debug log from the last line of the output.
- The state of the services, in 64-bit Windows PowerShell as Administrator on the same server: `Get-Service W3SVC, WAS, MSExchangeHM, MSExchangeHMRecovery`
## Parameters

Parameter | Description
----------|------------
Scope | Which keys to replace: `All` (default), `MachineKey` or `DataProtection`.
BackupOldKeys | Saves a backup of the existing keys before resetting them, so that `-RestoreFromBackup` can bring them back. This is not a backup-only operation: IIS is restarted and the selected keys are replaced. Off by default. Delete the backup folder once you no longer need it.
BackupPath | Parent folder for backups. Default: `<SystemDrive>\ExchangeAspNetKeys\Backup`.
StatePath | Folder for the record of the last reset, used by `-Check` and written by a restore. Default: `<SystemDrive>\ExchangeAspNetKeys\State`.
Check | Reports how the keys are stored and whether the last reset completed. Makes no changes and never updates the script; a newer version is only reported.
RestoreFromBackup | Backup folder created with `-BackupOldKeys`. Restores the old keys and restarts IIS. The folder and its files must be accessible only to SYSTEM and Administrators. Before anything is changed, the saved Data Protection files are checked as a key ring: a file that is not a readable key or revocation, or a key id in more than one file, stops the restore. The restore cannot check that the saved secrets can be decrypted (only the application's account can), so afterwards check that data protected before the reset can still be read. The Data Protection files are restored first; if the machine-wide key then cannot be restored, the Data Protection files are put back as they were, and any file that cannot be put back is named in the error.
ScriptUpdateOnly | Only updates the script without performing any other actions.
SkipVersionCheck | Skips the automatic version check and script update.

## After an Exchange update

Exchange cumulative updates and security updates replace the Exchange `web.config` files. Because the script keeps `AutoGenerate,IsolateApps` and replaces the machine-wide key itself, an update does not bring the old key back. Run `-Check` after an update; it reports explicit keys if any were added.

## Frequently asked questions

**`-Check` still returns 2 after the reset. Is the server OK?**

Yes. Exit code 2 means the reset is complete: the old keys are deleted and can no longer be used, but there is no usable new Data Protection key yet. Usually none has been created yet, and nothing else needs to be done. If `-Check` lists a key created after the reset as expired or revoked, follow the warning in its output.

Data Protection creates a new key by itself the first time an application on the server protects data with it. There is no fixed time, and the script cannot create the key in advance. Which Exchange applications use Data Protection depends on the Exchange build (`-Check` lists them):

- Exchange Server SE RTM: only EAC on the back end (`Exchange Back End/ecp`). EAC runs on the server that hosts the signed-in administrator's mailbox, so the key is created when such an administrator signs in to EAC on this server.
- Exchange Server SE CU1 and later: also Outlook on the web, EWS, ActiveSync, Autodiscover and the other front-end applications, so the key is usually created soon after clients connect again.

On a server without local mailboxes (for example, one used only for SMTP relay or recipient management), or where all mailboxes are in Exchange Online, the key may not be created for a long time, or at all. This is expected. Mail flow and SMTP relay do not use these keys, and the server can stay in production. Do not create mailboxes or change the configuration only to create the key. If you want to confirm the reset sooner on a server that hosts mailboxes, sign in to EAC with an administrator whose mailbox is on that server, then run `-Check`.

**`-Check` lists several Data Protection key files, and most of them are expired. Are these keys of different applications?**

No. All Exchange applications that use Data Protection share one key ring in the SYSTEM profile. Data Protection creates a new key about every 90 days and keeps the older keys, also after they expire, so that data protected with them can still be read. A reset with the default scope (`All`) or `-Scope DataProtection` deletes all of them at once; `-Scope MachineKey` leaves them unchanged. You do not need to renew them one by one.

**I cannot open the debug log.**

This is by design: only SYSTEM and Administrators can read it. With User Account Control, a normal window does not use administrator rights, even for an administrator. Do not change the permissions of the file; open it from an elevated session, for example `notepad.exe <path of the log>` in Windows PowerShell started with Run as administrator.
