# Windows password credential provider changes

## 1. First response

Use this guide when a Windows endpoint reports a change to the built-in password credential provider, an unexpected module in `LogonUI.exe`, or a related file alert. The SOC analyst conducts initial triage. Incident response (IR) coordinates containment and recovery with the endpoint and identity teams.

**Protect credentials.** Treat `cp.log` as restricted evidence that may contain plaintext passwords. Do not display its contents, search it for passwords, or attach it to tickets, chat, shell transcripts or the SIEM. Record file metadata and a restricted evidence reference. Only authorized IR personnel should collect the file.

1. **Identify the device.** Record the device ID, hostname, operating system build, alert time in UTC, source, event record ID and affected object. Check the last successful telemetry delivery from that device.
2. **Check authorization.** Find the change request and confirm the affected device, maintenance window, approved module and expected publisher with the change owner. A matching time alone is insufficient.
3. **Check the provider.** Compare the registered path, module identity, owner and access permissions with an approved baseline. Use the integrity procedure in section 2. Record any missing evidence.
4. **Determine whether the module was loaded.** Correlate the provider change with module events or the endpoint's current process inventory. Record the module path, hash, process ID and process creation time when available.
5. **Assign a priority.** Use the table below. If LogonUI has loaded an unexpected module, notify IR and the identity team immediately. Coordinate containment before asking anyone to sign in again.

| Evidence | Suggested priority | Analyst action |
|---|---|---|
| An unexpected provider module is loaded in `LogonUI.exe`, or credible evidence indicates credential exposure | Critical | Engage IR and identity responders immediately. Follow section 3. |
| An unauthorized provider change, an unexpected provider file, or a known module hash on a managed endpoint | High | Notify endpoint responders, preserve evidence and determine whether the module was loaded. |
| A task name, a temporary file or a logon-related event without a confirmed link to a provider change | Investigate | Collect the related device, process and change records. Check for legitimate administrative activity. |
| Required telemetry or the provider key cannot be read | Incomplete assessment | Open a collection issue. Keep any existing incident priority until the missing evidence is resolved or the risk owner accepts the uncertainty. |

Correlate events on the same device using UTC time and a common object, process or session. A process ID can be reused. Pair it with a creation time or process GUID. Do not escalate solely because two events occurred close together.

## 2. Check provider integrity

On 64-bit Windows, use a trusted 64-bit management tool to inspect the native registry view. Prefer an existing endpoint management or EDR connection to avoid entering credentials on a suspected device.

| Object | What to check |
|---|---|
| Provider | Built-in Windows password credential provider, CLSID `{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}` |
| Registry key | `HKLM\SOFTWARE\Classes\CLSID\{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}\InprocServer32` |
| Default value | Preserve the raw value, its type and the fully resolved local path. Compare the path with `%SystemRoot%\System32\credprovs.dll` and the approved baseline for that build. |
| Module | Check the actual file, signature status, publisher and hash against a trusted inventory for the same Windows build and update level. |
| Key permissions | Compare the owner and discretionary access control list (DACL) with the approved configuration. Record both current and previous values if available. |

Inspect the raw registry value before accessing the file. If it points to a network location or an unapproved path, preserve the value and escalate without opening the target.

For an approved local path, use the [read-only password provider check](ARTICLE/detection/check_password_provider.ps1) as an initial screen for this provider. The script checks the reported path, file name and signature. It does not evaluate the owner, DACL, registry value type, loaded modules or other providers.

- **`OK`** means the script's checks passed. Continue the investigation if earlier events indicate a change or an unexpected module remains loaded.
- **`SUSPECT`** requires review. Determine whether the key was accessible, whether the file exists and whether the path and signature match the baseline. Record the specific reason.
- **Missing output, access errors or missing keys** require a separate coverage check. The script can report an unreadable key as missing. Confirm the registry view and permissions before drawing a conclusion.

An expanded path and a path containing an environment variable can identify the same file. A value type or key owner alone does not establish compromise. Compare third-party providers with the organization's approved software inventory.

## 3. Containment and recovery

### Contain and preserve

1. **The IR lead** coordinates device isolation with endpoint operations under the incident response policy. Use a separate trusted administrative device. Prevent further interactive credential entry on the affected endpoint.
2. **The endpoint responder** preserves relevant event records, the current registry value and security descriptor, task metadata, loaded-module inventory and file metadata. If feasible, preserve volatile evidence before disruptive actions. Do not delay urgent containment to complete collection.
3. **The evidence custodian** records the source device, UTC collection time, collector, hash, transfer history and access restrictions for collected evidence. Store sensitive material in the approved evidence system. Share only its reference with the case owner.

### Determine the exposure window

- **Start** with the earliest credible evidence of an unauthorized change or unexpected module. If records begin after the suspected change, document the earliest available record and mark the start time unknown.
- **End** the window only when responders establish that the affected provider configuration has been restored and the unexpected module is no longer active. A registry restoration event alone cannot establish that the module has left memory.
- **Scope** interactive sessions, unlocks and relevant authentication attempts during the window. Prioritize privileged accounts. A file creation or successful logon alone cannot confirm that a particular password was exposed. An unsuccessful authentication attempt can still require review.

The identity team determines which credentials to reset and which sessions or tokens to revoke. Coordinate these actions from a trusted device. Check other endpoints and identity records for related activity.

### Close the case

For an authorized change, record the approval, matching baseline, supporting event IDs and reason for closure. For an incident, obtain confirmation from the responsible teams before closing.

- [ ] Endpoint operations confirmed the approved configuration, module identity, owner and DACL from a trusted source independent of the affected host.
- [ ] IR confirmed that the unexpected module is absent from active processes and that remaining artifacts have been handled under the evidence policy.
- [ ] The identity team documented potentially affected accounts, completed protective actions and identified any continuing risk.
- [ ] The SOC confirmed telemetry delivery and recorded the time bounds, unresolved gaps, evidence references, follow-up owner and closure decision.

## 4. Evidence sources and audit requirements

Confirm that each required channel is enabled, retained and forwarded. Check the data available for the incident interval before treating an empty search as evidence. Preserve the source channel, device and record ID with every event.

### Windows Security

For registry events, check the effective system access control list (SACL) on the provider key. Its audit entries must cover the relevant accounts and rights. Confirm effective inheritance with endpoint operations. Scope the audit to the required activity and monitor event volume.

| Event ID | Collection requirement | Evidence to examine |
|---|---|---|
| 4657 | Audit Registry, success, with Set Value auditing on the key | Compare `ObjectName`, `ObjectValueName`, `OldValue` and `NewValue`. Confirm how the collector represents the default value. |
| 4670 | Audit Registry, success, with Write DAC or Write Owner auditing as applicable | Compare `OldSd` and `NewSd` for an owner or DACL change. Identify the requesting process and security principal. |
| 4663 | Audit Registry, success, with a matching SACL entry | Review the object and access rights used. Read access alone is insufficient to establish modification. |
| 4698, 4699, 4702 | Audit Other Object Access Events, success | Identify task creation, deletion and update. Distinguish the actor from the configured task account. Keep task XML in restricted evidence storage. |
| 4688 | Audit Process Creation, success | Correlate parent and child processes. Command-line collection requires a separate policy and can expose sensitive arguments. |
| 4624, 4625 | Audit Logon, success or failure as appropriate | Review account, logon type and time. For 4624, use `IpAddress` in raw XML and record missing addresses as unknown. Use `TargetLogonId` for the new session when available. |
| 4719, 1102 | Monitor the Security channel | Review audit policy changes and Security log clearance. Windows records 4719 independently of the Audit Policy Change setting. Investigate gaps in collection. |

### Sysmon and operational channels

| Source | Event IDs | Analyst action |
|---|---|---|
| Sysmon | 13 | Inspect the registry value path and data. Distinguish a change away from the approved value from a return to it. |
| Sysmon | 7 | Identify the module loaded by `LogonUI.exe`. Collect image path, hash and signature fields. ImageLoad collection requires configuration. Confirm the signature separately if its status is unavailable. |
| Sysmon | 11 | Review file creation or overwrite activity and the responsible process. A file event provides no evidence of the file's contents. |
| Sysmon | 1 | Correlate the parent process, process GUID, account and time with registry and file activity. |
| TaskScheduler/Operational | 106, 140, 141, 200, 201 | Correlate task registration, changes, deletion and action history. Use Security 4698 or 4702 for task definitions when available. |
| Microsoft-Windows-PowerShell/Operational | 4104 | Confirm Script Block Logging coverage. Reassemble fragments by device, script block ID and message number in a restricted environment. |
| Windows PowerShell | 400, 800 | Review host and pipeline context when present. Restrict access to command text. |
| WinRM/Operational | 91 | Correlate remote management activity with logon and network records. Record the source address only when supported by the evidence. |
| TerminalServices-LocalSessionManager/Operational | 21, 22, 24, 25 | Correlate session logon, shell activity, disconnection and reconnection. Record the fields actually present in each event. |

Normalize device time zones to UTC. Preserve the original timestamp and note clock skew. Treat unknown source addresses, missing fields and collection failures as distinct from negative findings.

## 5. Detection rules

### Repository rules

Use the rule that matches the available data source. Both rules are experimental. Confirm the field mappings in the target SIEM before enabling alerts.

| Rule | Scope and interpretation |
|---|---|
| [Sysmon registry rule](ARTICLE/detection/sigma_sysmon13_password_provider_inprocserver32.yml) | Selects the default value of the provider registration and excludes specific spellings of the expected module path. Review the underlying events for the complete history. |
| [Security 4657 rule](ARTICLE/detection/sigma_security4657_password_provider_inprocserver32.yml) | Selects the provider key and excludes specific new values. The selection covers other values under the same key. Check `ObjectValueName` before classifying a default-value change. |

### Supplemental Sigma rules

The following rules provide context for investigations. The first retains changes in both directions. Avoid duplicate alerts if a repository rule covers the same event. The other rules require image or file telemetry. Assign incident severity based on the evidence in section 1.

```yaml
title: Windows Password Provider Default Value Change
id: 3f1c2a7e-6b4d-4c8e-9a10-5d2b7c8e9f01
status: experimental
description: Records changes to the default value of the built-in password provider, including restoration.
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|endswith: '\CLSID\{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}\InprocServer32\(Default)'
  condition: selection
falsepositives:
  - Approved Windows servicing or provider repair
level: medium
```

```yaml
title: LogonUI Module Load With Signed Field Set to False
id: 8a2d4e6f-1c3b-4f5a-8b7c-9d0e1f2a3b4c
status: experimental
description: Flags LogonUI image loads for which the source reports Signed as false.
logsource:
  category: image_load
  product: windows
detection:
  selection:
    Image|endswith: '\LogonUI.exe'
    Signed: 'false'
  condition: selection
falsepositives:
  - Approved modules with unavailable signature information
level: high
```

```yaml
title: LogonUI File Activity in Windows Temp
id: c4e6f8a0-2d1b-4e3f-8a5c-7b9d0e1f2a3d
status: experimental
description: Identifies files created or overwritten by LogonUI under the Windows temporary directory.
logsource:
  category: file_create
  product: windows
detection:
  selection:
    Image|endswith: '\LogonUI.exe'
    TargetFilename|startswith: 'C:\Windows\Temp\'
  condition: selection
falsepositives:
  - Diagnostic files created by approved sign-in software
level: medium
```

Before deployment, check the default-value label, the representation of the `Signed` field and the Windows directory for each data source. Map `registry_set`, `image_load` and `file_create` to the corresponding event types in the SIEM. Compare expected matches against approved maintenance and unrelated activity. Record the rule ID, data source, owner and review date.

## 6. Investigation queries

Use each KQL block independently in the indicated service. Select the affected device and incident interval in the search interface or add the appropriate device filter. Adjust the one-day lookback to cover the full interval. Confirm table availability, data freshness and field mappings before interpreting an empty result. The file examples assume Windows is installed in `C:\Windows`.

### Defender XDR - Provider registry history

Review the action and value name before comparing old and new data. The query includes changes to named values under the key and changes back to the baseline.

```kusto
DeviceRegistryEvents
| where Timestamp >= ago(1d)
| where RegistryKey endswith @"\CLSID\{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}\InprocServer32"
| project Timestamp, DeviceId, DeviceName, ActionType, RegistryKey,
          RegistryValueName, PreviousRegistryValueData, RegistryValueData,
          InitiatingProcessFileName, InitiatingProcessId
| order by Timestamp asc
```

### Defender XDR - Modules loaded by LogonUI

Compare returned paths and hashes with the approved inventory. A missing hash requires independent file identification.

```kusto
DeviceImageLoadEvents
| where Timestamp >= ago(1d)
| where InitiatingProcessFileName =~ "LogonUI.exe"
| project Timestamp, DeviceId, DeviceName, InitiatingProcessId,
          FileName, FolderPath, SHA256, SHA1
| order by Timestamp asc
```

### Defender XDR - File activity

Inspect `ActionType` to distinguish file creation, modification and deletion. The temporary directory selection includes related filenames and other activity by LogonUI. Review metadata only.

```kusto
DeviceFileEvents
| where Timestamp >= ago(1d)
| extend Directory = trim_end(@"\\+", FolderPath)
| where (Directory =~ @"C:\Windows\System32" and FileName =~ "cplog2.dll")
    or (Directory =~ @"C:\Windows\Temp" and
        (InitiatingProcessFileName =~ "LogonUI.exe" or
         FileName in~ ("cp.log", "cplog2_signed.dll", "cp_mode3c.ps1",
                       "cp_rollback_all.ps1", "cp_real.txt", "cp_acl_backup.txt",
                       "cp_owner_backup.txt", "cp3c_out.txt", "cp_rb_out.txt")))
| project Timestamp, DeviceId, DeviceName, ActionType, FolderPath, FileName,
          InitiatingProcessFileName, InitiatingProcessId
| order by Timestamp asc
```

### Defender XDR - Scheduled task process context

Use process metadata to investigate task activity involving the Windows temporary directory. Review arguments only in the restricted event viewer if needed.

```kusto
DeviceProcessEvents
| where Timestamp >= ago(1d)
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine contains @"Windows\Temp" or ProcessCommandLine contains "Windows/Temp"
| project Timestamp, DeviceId, DeviceName, FileName, ProcessId,
          InitiatingProcessFileName, InitiatingProcessId
| order by Timestamp asc
```

### Microsoft Sentinel - Task registration and changes

Use this query only where the Security channel is ingested into `WindowsEvent` and `EventData.TaskName` is populated. If the connector uses another table or does not parse the task name, review the original events for the same IDs using that connector's schema.

```kusto
WindowsEvent
| where TimeGenerated >= ago(1d)
| where Channel =~ "Security" and EventID in (4698, 4699, 4702)
| extend TaskName = tostring(EventData.TaskName)
| where TaskName in~ ("HealthChk", "SysLock")
    or TaskName endswith @"\HealthChk" or TaskName endswith @"\SysLock"
| project TimeGenerated, Computer, EventRecordId, EventID, TaskName,
          ActorSid = tostring(EventData.SubjectUserSid)
| order by TimeGenerated asc
```

## 7. Reference indicators

Use these indicators to search the fleet for related activity. A name match alone requires corroboration. Use SHA-256 to confirm the file identity and module telemetry to determine whether a process loaded it.

| Category | Indicators |
|---|---|
| Provider module | `C:\Windows\System32\cplog2.dll` |
| Sensitive evidence | `C:\Windows\Temp\cp.log` |
| Other files in Windows Temp | `cplog2_signed.dll`, `cp_mode3c.ps1`, `cp_rollback_all.ps1`, `cp_real.txt`, `cp_owner_backup.txt`, `cp_acl_backup.txt`, `cp3c_out.txt`, `cp_rb_out.txt` |
| Task names | `HealthChk`, `SysLock` |
| Certificate subject | `CN=CP Code Sign` |
| Certificate serial number | `47A1D0A1685EFAC6A36E7A64072D01A3ABE9A029` |
| Certificate SHA-1 thumbprint | `3A79F79E328A2E3804FDE8837B31F6F6FC28BCCD` |
| Module MD5 | `5D6D4C30446D2A484C57A0A6C69EC9D2` |
| Module IMPHASH | `A171F937C8446E345068D6FD50951A3F` |

### SHA-256 reference values

The module entry identifies the file by contents regardless of its name on the endpoint. Text file hashes depend on the exact bytes, including line endings.

| File | SHA-256 |
|---|---|
| `cplog2_signed.dll` | `2834d431bbfdac3f0ec8020eb7d8f84d5baaba6228645328f5551c6d5a7ba843` |
| `cp_mode3c.ps1` | `da7f1c5a5b7b42c4818f327ccf3772f895c9463d750587a2b1846a65d79abe75` |
| `cp_rollback_all.ps1` | `8309fde111f8b680bb54180a6d9dc12ca33e8bcdbf5bd95481030aa9fe65da13` |
| `cplog.c` | `b9521600dbe95f65085392a7cce018e91a05145055a15afa833f9b35993e4e2e` |
| `cp.crt` | `8b38adfdec6b35abcb3fa385bacecc44e7e20c31f8e6bb9296bcc928271b1ed9` |

## 8. Case documentation

Use these fields for the shift handover. Label each conclusion as observed, inferred or unknown. Keep raw sensitive records in the evidence system.

| Case field | Required information |
|---|---|
| Ownership | Incident ID, analyst, priority, reason for any change in priority and next owner |
| Scope | Device ID, affected identities, UTC interval and any uncertainty in the start or end time |
| Evidence | Source channels, record IDs, module identity, restricted evidence references and collection gaps |
| Decision | Change approval status, containment actions, outstanding work and next review time |
| Resolution | Recovery evidence, sign-off by the responsible teams and reason for closure |

Apply MITRE ATT&CK tags only when supported by the evidence.

| Technique | Required context |
|---|---|
| T1556 Modify Authentication Process | Unauthorized change to an authentication component |
| T1546.015 Component Object Model Hijacking | Unauthorized redirection of a COM registration |
| T1112 Modify Registry | Confirmed unauthorized registry modification |
| T1053.005 Scheduled Task/Job - Scheduled Task | A scheduled task linked to the incident |
| T1021.006 Windows Remote Management | Remote management activity linked to the incident |
| T1059.001 PowerShell | PowerShell activity linked to the incident |
| T1056.002 GUI Input Capture | Evidence supporting capture of user input through a graphical interface |
