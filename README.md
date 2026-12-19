# Windows Update Tools

Modular PowerShell tools for auditing and installing Windows and Microsoft Office Click-to-Run updates on Windows workstations.

**Version 2.0.15.** The scripts have not yet been validated on a live Windows workstation. Review and test them on a representative endpoint before production use. Run in elevated 64-bit Windows PowerShell 5.1, or as SYSTEM where appropriate.

## Run options

Run these one-liners in elevated 64-bit Windows PowerShell 5.1 or as SYSTEM. Review the source before running; the commands resolve a single commit so the controller and its dependencies come from the same revision.

### 1. Default – Interactive

Audit, update selection, signout and reboot prompts.

```powershell
$ref=(Invoke-RestMethod 'https://api.github.com/repos/ANiceBear/Windows-Update-Tools/commits/main').sha; $base="https://raw.githubusercontent.com/ANiceBear/Windows-Update-Tools/$ref/"; & ([scriptblock]::Create((Invoke-RestMethod ($base+'Install-CombinedUpdates.ps1')))) -ScriptBaseUri $base
```

### 2. Fast – Unattended

All non-feature updates (option 5) and Office; honors deferrals; no signout or reboot.

```powershell
$ref=(Invoke-RestMethod 'https://api.github.com/repos/ANiceBear/Windows-Update-Tools/commits/main').sha; $base="https://raw.githubusercontent.com/ANiceBear/Windows-Update-Tools/$ref/"; & ([scriptblock]::Create((Invoke-RestMethod ($base+'Install-CombinedUpdates.ps1')))) -ScriptBaseUri $base -RunMode Fast
```

### 3. Force – Unattended with conditional reboot

All non-feature updates and Office; overrides supported deferrals; signs out only a verified session away for more than four hours; automatically requests a non-forced restart after finalization only if Windows reports an update restart requirement or pending file rename operations.

```powershell
$ref=(Invoke-RestMethod 'https://api.github.com/repos/ANiceBear/Windows-Update-Tools/commits/main').sha; $base="https://raw.githubusercontent.com/ANiceBear/Windows-Update-Tools/$ref/"; & ([scriptblock]::Create((Invoke-RestMethod ($base+'Install-CombinedUpdates.ps1')))) -ScriptBaseUri $base -RunMode Force
```

### 4. Feature Update – Unattended

Feature updates only; skips Office; honors feature timing/target policies; no signout or reboot.

```powershell
$ref=(Invoke-RestMethod 'https://api.github.com/repos/ANiceBear/Windows-Update-Tools/commits/main').sha; $base="https://raw.githubusercontent.com/ANiceBear/Windows-Update-Tools/$ref/"; & ([scriptblock]::Create((Invoke-RestMethod ($base+'Install-CombinedUpdates.ps1')))) -ScriptBaseUri $base -RunMode Feature
```

### 5. Audit only – Read-only

Reports missing Windows and Office updates without installing anything.

```powershell
$ref=(Invoke-RestMethod 'https://api.github.com/repos/ANiceBear/Windows-Update-Tools/commits/main').sha; $base="https://raw.githubusercontent.com/ANiceBear/Windows-Update-Tools/$ref/"; & ([scriptblock]::Create((Invoke-RestMethod ($base+'Install-CombinedUpdates.ps1')))) -ScriptBaseUri $base -ScanOnly
```

### Mode comparison

| Mode | Windows scope | Office | Separate signout | Restart |
| --- | --- | --- | --- | --- |
| Interactive (default) | Menu | Yes | Existing prompts | Existing approval prompt |
| Fast | Option 5; honor timing and driver deferrals | Yes | Never | None requested |
| Force | Option 5; override known timing deferrals and writable driver exclusion | Yes | Single verified non-executing session away >240 minutes only | Automatic only for a verified update restart requirement or pending file rename |
| Feature | OS feature updates only; honor feature timing/target policies | No | Never | None requested |
| Audit only | Scan only; no installation | Scan only | Never | None requested |

**Force warning:** A restart inherently ends signed-in sessions, regardless of their idle time. Use Force only in an approved maintenance window.

### Local execution

Download or clone the repository and keep all six PowerShell files together. Run from that directory:

```powershell
.\Install-CombinedUpdates.ps1
.\Install-CombinedUpdates.ps1 -RunMode Fast
.\Install-CombinedUpdates.ps1 -RunMode Force
.\Install-CombinedUpdates.ps1 -RunMode Feature
.\Install-CombinedUpdates.ps1 -ScanOnly
```

Default full logs and JSON reports: `C:\UpdateLogs`.

### Remote execution notes

For controlled production deployments, use an explicitly reviewed, fixed commit SHA instead of resolving the latest main branch. This command executes code with the caller's privileges; commit consistency does not authenticate or validate the safety of newly published code. Never run an unreviewed remote script as administrator. The controller downloads its five dependencies over HTTPS into a restricted local staging directory, checks their PowerShell syntax, and attempts to remove them after completion.

## Interactive workflow

1. Before auditing, snapshot all installed power plan settings, export the original active plan, and activate a temporary AC maintenance plan (except ScanOnly). Then assess signed-in sessions and, when eligible, offer signout before the Windows/Office audit.
2. Prompt to install updates (Y/n). No valid response after 30 seconds approves updates, then proceeds to the selection menu.
3. Offer five Windows update modes: 1 Updates, 2 Updates and Drivers, 3 Drivers/Firmware, 4 Feature Update only (separate explicit Y required), 5 All non-feature updates. No valid response in 30 seconds selects All non-feature updates. Ask two red deferral-override questions; each defaults No after 30 seconds. Office updates proceed regardless of Windows mode.
4. Signout already occurred or was declined before audit; no additional signout prompt.
5. Maintain the temporary plan throughout servicing: AC sleep/hibernate Never, lid-close Do nothing, CPU minimum/maximum 100% and energy performance preference set to performance where supported. Existing plans are not edited; battery-capable systems retain their original DC values.
6. Start Windows and Office workers concurrently. No forced process termination or forced Office application shutdown. Windows respects the configured update source and stops at reboot boundaries. Office respects its configured channel, version and management policies.
7. Restore original power plan and remove temporary plan. Retain snapshot and export. Summarize installed, failed, deferred and unverified results. Only after the final reports, summary and cleanup are complete, offer a one-time non-forced reboot at 20:00:30 PC-local time or later if affirmative Windows reboot evidence exists. Explicit administrator approval is required; the final prompt defaults to No after five minutes. Closing the console before approval creates no new reboot task. Approved maintenance runs cancel any prior task of this workflow before patching. Updates installed or an Office application restart alone do not justify rebooting. Check Windows Update Agent, registry indicators and Configuration Manager (if installed); recheck at task execution and skip if the computer already rebooted or evidence cleared (except an explicit same-boot WUA per-update restart result). A busy installer or open application can prevent the restart. No daytime catch-up.

Keep laptops plugged in during maintenance. Power policies, Modern Standby, firmware and critical battery actions may override the AC settings. An older script that disabled hibernation or changed battery settings will not have those settings restored automatically.

## Files

| File | Responsibility |
| --- | --- |
| Install-CombinedUpdates.ps1 | Main controller: prompts, dependency handling, jobs, power settings, reboot, summary |
| Get-MissingWindowsUpdates.ps1 | Read-only Windows and Office audit |
| Install-OfficeUpdates.ps1 | Channel-aware Office Click-to-Run update and verification |
| Invoke-WindowsUpdateEngine.ps1 | Shared Windows Update engine; All, Software, SoftwareAndDrivers, DriversOnly, FeatureOnly |
| Get-WindowsUpdatePolicy.ps1 | Shared policy guard and reversible blocker remediation |
| Get-InteractiveSessionSnapshot.ps1 | Shared native interactive-session inventory |

No duplicate Windows Update wrapper scripts are required.

## Options

```powershell
.\Install-CombinedUpdates.ps1 -ScanOnly
.\Install-CombinedUpdates.ps1 -NoSignOutPrompt
.\Install-CombinedUpdates.ps1 -NoScheduledReboot
.\Install-CombinedUpdates.ps1 -LogDirectory 'D:\UpdateLogs'
.\Install-CombinedUpdates.ps1 -OfficeTimeoutMinutes 60
.\Install-CombinedUpdates.ps1 -FeatureTitle '*25H2*'
```

Run the Windows engine directly if needed (the standalone engine only reports reboot requirements and never initiates or schedules a reboot):

```powershell
.\Invoke-WindowsUpdateEngine.ps1 -Mode All -NoRebootPrompt
.\Invoke-WindowsUpdateEngine.ps1 -Mode Software -NoRebootPrompt
.\Invoke-WindowsUpdateEngine.ps1 -Mode FeatureOnly -NoRebootPrompt
```

Default logs and JSON reports: C:\UpdateLogs. The read-only audit's console output is captured when invoked by the controller. Office MSI/Store servicing, separate OEM update utilities and third-party patching are not included. A reboot boundary may require another update pass. Office servicing may be deferred when applications remain open; a timeout is not proof that servicing stopped.

Cancel the scheduled restart if necessary:

```powershell
Unregister-ScheduledTask -TaskName 'CombinedUpdates-EveningRestart' -Confirm:$false
```

## Testing and deployment

Use an isolated workstation or virtual machine to verify the audit, menu defaults, update workers, logging, AC settings, and scheduled reboot before wider deployment. Native console key input is required for interactive choices; unsupported remote consoles use the timeout defaults. Review the logs and repeat the audit after restart.

This project makes persistent system changes when update approval is granted. Back up important data, obtain authorization, and schedule a suitable maintenance window. No warranty or production validation is implied by public availability.

## Update deferrals and notification behavior

The audit and installer honor detected Group Policy, effective device MDM policy and local Windows Update pause/deferral settings. The guard conservatively applies restrictions from any detected source, checks target feature release/product and driver exclusions, and rechecks policy before download and installation. Day-based deferral uses WUA LastDeploymentChangeTime (last publication on the configured server, not guaranteed original Microsoft release); revisions can be deferred longer, and unreadable dates or policies defer affected updates rather than overriding them. The configured WUA source remains unchanged. All normal updates exclude feature and unclassified upgrades, even with a deferral override. Only allowlisted disabling values are remediated; other policy values are unchanged. Office retains its own channel and update-policy checks. The controller sends no user-session notifications, including reboot, signout and signout cancellation popups. All advisories and countdowns are admin-console/log only. An explicitly approved signout may close unsaved work without warning. Quiet-mode Windows updates that declare possible user interaction are attempted using WUA quiet installation; the flag is advisory, not an exclusion. Office is launched with displaylevel=false, forceappshutdown=false and a hidden process window. Native Windows, Office and driver notifications and shutdown/signout screens remain outside the script's full control; notification policies are not modified.

The final reboot prompt is separate from the 30-second update/signout prompts. It is presented only when reboot evidence exists and maintenance finalization succeeded; it waits up to 300 seconds, defaults to No, and requires explicit administrator approval. -NoScheduledReboot skips this question. Audit-only and declined-update runs do not change existing tasks. Native Windows restart policies are not changed.

## Temporary power settings and recovery (v2.0.8)

Non-scan-only runs snapshot power settings before dependency downloads or scanning. The log directory retains PowerSnapshot-<run>.json (all enumerated plans including hidden AC/DC settings, sleep states, original and temporary GUIDs, recovery instructions) and PowerSnapshot-<run>.pow (original active plan export). The controller duplicates the High Performance template only on confirmed battery-free AC systems when available; otherwise it clones the original plan. Existing plans and global Hibernate settings are not edited. Battery-capable systems retain DC settings; hardware support for individual AC values varies.

Restore and remove the clone in finalization, including declined updates or handled errors, before the final report and reboot question. If a different plan became active during maintenance, preserve that newer selection. If restoration fails, no new reboot task is offered. Forced process termination, power loss or a crash can bypass finalization: use the original GUID from the JSON in elevated PowerShell (powercfg /setactive <original-guid>); if missing, import the saved .pow with that GUID first. Confirm the original plan is active, then delete only the temporary GUID (powercfg /delete <temporary-guid>). No persistent recovery task is installed. Snapshots are retained for recovery and audit. Connectivity cannot be guaranteed against battery depletion, network failure, firmware behavior or policy overrides.

## Update selection and deferral override (v2.0.9)

Menu: 1 Updates (software/security), 2 Updates and Drivers (software/security plus drivers/firmware), 3 Drivers/Firmware only, 4 Feature Update only, 5 All normal updates (same scope as option 2; no feature or unclassified upgrades). Office remains independent of this menu. A 30-second selection timeout defaults to All non-feature updates. Only explicit option keys are accepted; Enter, blank input and other invalid keys do not accept defaults early. All Y/N prompts accept only Y or N; the final reboot approval still has a five-minute No default. The separate signout cancellation countdown retains N/Esc.

After selecting a mode, the administrator sees red OVERRIDE and Are you sure? prompts, each with a 30-second default No. Both must receive a fresh explicit Y. The override applies only to known supplemental pause/deferral timing restrictions for updates offered by the configured WUA source; it does not change registry or MDM policy, target release/product, driver exclusions, update source, unreadable policy or metadata, quiet-install safeguards, or Office policies. Windows may withhold updates or refuse installation despite this approval. Override decisions and affected update reasons are logged and included in reports. Standalone engine modes also accept SoftwareAndDrivers and DriversOnly; the explicit OverrideDeferrals switch is intended for use by the confirmed controller or a separately authorized administrator.

## Concise deferred-update reporting (v2.0.10)

Audit lists each offered policy-deferred update, reason and whether the two-confirmation timing override is available, even if a pending reboot or busy installer blocks installation. The audit result includes the deferred update inventory and policy-read status. The final Windows report lists actual policy-deferred updates in the selected mode with the same reason and override label. Native source-withheld updates cannot be enumerated. Target releases, excluded drivers, unreadable policy and other hard restrictions are not overridable.

## Session activity, feature separation and quiet prompts (v2.0.11)

Power snapshot/temporary plan precede dependency initialization. Native WTS session inventory and signout question precede the Windows Update audit. ScanOnly performs read-only session assessment and never signs out or changes power. An approved signout can therefore occur even if updates are later declined. For a single verified session, default Yes only when confirmed away for strictly more than 120 minutes at or after 18:00 PC local time, or more than 720 minutes at any time. WTS last input or disconnect timestamps provide primary evidence; quser, console identity and matching lock/disconnect events corroborate when available. Unavailable or conflicting activity evidence never defaults Yes. Console input must remain available for signout; no signout if activity, connection, lock state, logon identity or eligibility changes during the cancellation period. No bulk signout or executing-session signout. No ScreenConnect API dependency. No repeated countdown lines or per-invalid-key messages.

All/SoftwareAndDrivers include software, drivers and firmware only; All is the default. Option 5 and option 2 intentionally have identical scope to preserve menu compatibility. FeatureOnly requires choosing option 4 and separately answering Y (30-second default No); declining skips Windows installation rather than silently choosing another mode. Office retains independent behavior. Standalone FeatureOnly is an explicit separate engine invocation. Unclassified upgrades and feature/unknown bundles are excluded from normal modes; WUA metadata classification cannot guarantee detection of mislabelled packages. All reports and power restoration still precede the final 300-second reboot approval.

## Update-disable registry remediation (v2.0.12)

Normal combined runs check disabling settings before the audit scan and again at the Windows worker start, before creating a new WUA session. ScanOnly and standalone audit are read-only. Red console findings show path, value, data, reason and action; combined and worker JSON preserve inspection and remediation results. Each pass exports every affected parent key and saves OriginalValues.json before modifying any value, into WU-RegistryBackup-<run> under the configured log directory. Only matching DWORD disabling values (NoAutoUpdate, DisableWindowsUpdateAccess, SetDisableUXWUAccess, DisableUXWUAccess) are removed from allowlisted machine/legacy/local and GP-cache paths. Disabled wuauserv is changed to Manual, never deleted. Restart/start wuauserv only after changes; do not force-stop dependencies or restart a busy installer. If settings reappear after WUA scan/download, stop Windows installation and rerun for a fresh scan. MDM effective policy, invalid WSUS source, public endpoint restrictions and other disabled services are reported, not forcibly rewritten. No gpupdate, cache deletion, deferral/feature/driver policy changes, or automatic reboot is introduced. As of v2.0.13, these changes are restored in finalization; see current behavior below. Management may reapply policy, and native automatic updates/restarts may resume while the settings are cleared. Review governing policy with the endpoint owner.

## Unattended mode behavior (v2.0.13)

All three unattended modes skip the separate audit and all input prompts. Windows still performs native applicability and readiness scans. They display update installation/result lines and a short summary with the full combined log and JSON paths; detailed worker logs, inventory, policy backups and power snapshots remain in the log directory. No worker forcibly closes Office apps. Force requests an immediate non-forced restart only if affirmative Windows Update/servicing restart evidence or nonempty PendingFileRenameOperations/PendingFileRenameOperations2 exists at finalization. It checks the Windows worker's native WUA restart result, current Windows Update Agent and installer readiness, Windows Update RebootRequired, CBS RebootPending, and Configuration Manager reboot-pending status (if installed). Pending file rename operations qualify even if no updates were installed in this run. Computer rename, domain join, CBS RebootInProgress, and UpdateExeVolatile alone are logged as advisories and do not trigger Force restart. If no qualifying evidence is found, no restart is requested; a failed check alone is never a reboot trigger. Both worker results and logs must be available, the WUA installer must not be busy, and restoration/finalization must succeed. A restart inherently ends signed-in sessions, even if the user has not been idle for four hours; use Force only in an approved reboot window. Applications may veto the non-forced restart. A pending reboot or exclusive update can prevent additional updates in the same pass. Rerun as needed. Native Windows restart policies remain outside the controller's control.

## Temporary registry remediation (all install modes)

The existing blocker inspection and repair run before the separate audit (when used) and again before the engine scan. Allowlisted disabling values (including legacy NoWindowsUpdate/AUOptions) are removed temporarily, and known disabled Windows Update dependency services are temporarily set to Manual where permitted. Each pass exports affected parent keys and saves an OriginalValues.json manifest before mutation. An objectively invalid/missing WSUS endpoint with UseWUServer enabled permits temporary fallback by removing the disabling source flag and conflicting public endpoint restriction; valid managed update sources are preserved. Force additionally removes writable local quality/global pause and deferral values and driver exclusion before scanning. Feature and Fast leave intentional timing/target policies in place. MDM effective policy/provider state, valid WSUS selection, feature target/product, hidden updates, native safeguards and other source restrictions are not blindly reset. Managed policies can be reapplied or prevent offers; if a blocker reappears mid-scan/download, the engine safely stops instead of installing from a stale scan.

The engine restores its changes in finalization; the controller restores its earlier changes after workers finish, including handled errors and declined installs. Original data/type and service startup settings are verified; newly changed external values are preserved and logged as restoration issues. Service running state is not forcibly stopped to avoid interrupting servicing. Restart is suppressed if restoration fails. OriginalValues.json, .reg exports, remediation and restoration reports are retained for recovery if the console is killed, power is lost or the system crashes. Review individual values before manual recovery rather than importing entire keys over newer policy. ScanOnly does not modify anything.

## Quiet driver installation and results (v2.0.14)

The shared engine treats WUA `CanRequestUserInput` metadata as an advisory for all otherwise eligible updates, including drivers and firmware. By default it attempts installation using `ForceQuiet=true` and `AllowSourcePrompts=false`; it never falls back to prompting. WUA may return an unsupported quiet-install action or another real error, and device disruption or native notifications can still occur. The explicit standalone `-AllowInteractive` switch retains its existing meaning. Policy, applicability, exclusive-update and reboot-boundary checks are unchanged.

Reports distinguish failed/incomplete operations from skipped/not-started updates and not-attempted/unconfirmed updates. A batch-level exception is recorded as unconfirmed rather than inventing an individual result. Policy deferrals remain separately reported. `FailedOrSkipped` is retained as the sum for legacy consumers, and new `Failed` and `Skipped` fields are included in JSON and controller summaries. Driver diagnostics include UpdateID, revision, hardware ID (when available), interaction flag, reboot behavior and per-update results. Identical titles alone do not imply duplicate packages. PendingFileRenameOperations remains advisory for Windows installation readiness and is not cleared. The interactive, Fast and Feature modes and temporary blocker restoration introduced in v2.0.13 remain unchanged; from v2.0.15 Force automatically restarts only for verified update restart evidence or pending file rename operations.
