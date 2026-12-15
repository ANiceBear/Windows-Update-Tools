# Windows Update Tools

Modular PowerShell tools for auditing and installing Windows and Microsoft Office Click-to-Run updates on Windows workstations.

**Version 2.0.10.** The scripts have not yet been validated on a live Windows workstation. Review and test them on a representative endpoint before production use. Run in elevated 64-bit Windows PowerShell 5.1, or as SYSTEM where appropriate.

## Quick start

Download or clone this repository and keep all six PowerShell files in the same directory. From an elevated Windows PowerShell console in that directory:

```powershell
.\Install-CombinedUpdates.ps1
```

### Audit only (no installation, power changes or scheduled reboot)

```powershell
.\Install-CombinedUpdates.ps1 -ScanOnly
```

### Remote execution

After reviewing and trusting the source, resolve the current commit once and retrieve the controller and its dependencies from that exact revision. Run the following in elevated Windows PowerShell:

```powershell
$ref=(Invoke-RestMethod 'https://api.github.com/repos/ANiceBear/Windows-Update-Tools/commits/main').sha; $base="https://raw.githubusercontent.com/ANiceBear/Windows-Update-Tools/$ref/"; & ([scriptblock]::Create((Invoke-RestMethod ($base+'Install-CombinedUpdates.ps1')))) -ScriptBaseUri $base
```

For an audit-only remote run, append -ScanOnly to the command. For controlled production deployments, use an explicitly reviewed, fixed commit SHA instead of resolving the latest main branch. This command executes code with the caller's privileges; commit consistency does not authenticate or validate the safety of newly published code. Never run an unreviewed remote script as administrator. The controller downloads its five dependencies over HTTPS into a restricted local staging directory, checks their PowerShell syntax, and attempts to remove them after completion.

## Workflow

1. Before auditing, snapshot all installed power plan settings, export the original active plan, and activate a temporary AC maintenance plan (except ScanOnly). Then audit missing Windows updates, Office build and channel.
2. Prompt to install updates (Y/n). No valid response after 30 seconds approves updates, then proceeds to the selection menu.
3. Offer five Windows update modes: 1 Updates, 2 Updates and Drivers, 3 Drivers/Firmware, 4 Feature Update, 5 Everything. No valid response in 30 seconds selects Everything. Ask two red deferral-override questions; each defaults No after 30 seconds. Office updates proceed regardless of Windows mode.
4. If a single verified interactive session exists, offer an optional signout (y/N). No response after 30 seconds declines. An approved signout provides a separate 30-second admin-console-only cancellation period. The executing session is never selected for signout.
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
| Get-WindowsUpdatePolicy.ps1 | Shared read-only policy and deferral guard |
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

The audit and installer honor detected Group Policy, effective device MDM policy and local Windows Update pause/deferral settings. The guard conservatively applies restrictions from any detected source, checks target feature release/product and driver exclusions, and rechecks policy before download and installation. Day-based deferral uses WUA LastDeploymentChangeTime (last publication on the configured server, not guaranteed original Microsoft release); revisions can be deferred longer, and unreadable dates or policies defer affected updates rather than overriding them. The configured WUA source remains unchanged. Everything means eligible updates only unless both override prompts are explicitly approved; no policy values are modified. Office retains its own channel and update-policy checks. The controller sends no user-session notifications, including reboot, signout and signout cancellation popups. All advisories and countdowns are admin-console/log only. An explicitly approved signout may close unsaved work without warning. Quiet-mode Windows updates that declare possible user interaction are skipped, including drivers/firmware. Office is launched with displaylevel=false, forceappshutdown=false and a hidden process window. Native Windows, Office and driver notifications and shutdown/signout screens remain outside the script's full control; notification policies are not modified.

The final reboot prompt is separate from the 30-second update/signout prompts. It is presented only when reboot evidence exists and maintenance finalization succeeded; it waits up to 300 seconds, defaults to No, and requires explicit administrator approval. -NoScheduledReboot skips this question. Audit-only and declined-update runs do not change existing tasks. Native Windows restart policies are not changed.

## Temporary power settings and recovery (v2.0.8)

Non-scan-only runs snapshot power settings before dependency downloads or scanning. The log directory retains PowerSnapshot-<run>.json (all enumerated plans including hidden AC/DC settings, sleep states, original and temporary GUIDs, recovery instructions) and PowerSnapshot-<run>.pow (original active plan export). The controller duplicates the High Performance template only on confirmed battery-free AC systems when available; otherwise it clones the original plan. Existing plans and global Hibernate settings are not edited. Battery-capable systems retain DC settings; hardware support for individual AC values varies.

Restore and remove the clone in finalization, including declined updates or handled errors, before the final report and reboot question. If a different plan became active during maintenance, preserve that newer selection. If restoration fails, no new reboot task is offered. Forced process termination, power loss or a crash can bypass finalization: use the original GUID from the JSON in elevated PowerShell (powercfg /setactive <original-guid>); if missing, import the saved .pow with that GUID first. Confirm the original plan is active, then delete only the temporary GUID (powercfg /delete <temporary-guid>). No persistent recovery task is installed. Snapshots are retained for recovery and audit. Connectivity cannot be guaranteed against battery depletion, network failure, firmware behavior or policy overrides.

## Update selection and deferral override (v2.0.9)

Menu: 1 Updates (software/security), 2 Updates and Drivers (software/security plus drivers/firmware), 3 Drivers/Firmware only, 4 Feature Update only, 5 Everything (including other upgrades). Office remains independent of this menu. A 30-second selection timeout defaults to Everything. Only explicit option keys are accepted; Enter, blank input and other invalid keys do not accept defaults early. All Y/N prompts accept only Y or N; the final reboot approval still has a five-minute No default. The separate signout cancellation countdown retains N/Esc.

After selecting a mode, the administrator sees red OVERRIDE and Are you sure? prompts, each with a 30-second default No. Both must receive a fresh explicit Y. The override applies only to known supplemental pause/deferral timing restrictions for updates offered by the configured WUA source; it does not change registry or MDM policy, target release/product, driver exclusions, update source, unreadable policy or metadata, quiet-install safeguards, or Office policies. Windows may withhold updates or refuse installation despite this approval. Override decisions and affected update reasons are logged and included in reports. Standalone engine modes also accept SoftwareAndDrivers and DriversOnly; the explicit OverrideDeferrals switch is intended for use by the confirmed controller or a separately authorized administrator.

## Concise deferred-update reporting (v2.0.10)

Audit lists each offered policy-deferred update, reason and whether the two-confirmation timing override is available, even if a pending reboot or busy installer blocks installation. The audit result includes the deferred update inventory and policy-read status. The final Windows report lists actual policy-deferred updates in the selected mode with the same reason and override label. Native source-withheld updates cannot be enumerated. Target releases, excluded drivers, unreadable policy and other hard restrictions are not overridable.
