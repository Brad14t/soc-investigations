# LogJammer: hacking tools and defense tampering on a Windows PC

| | |
|---|---|
| **Source** | [Hack The Box Sherlock](https://app.hackthebox.com/sherlocks/LogJammer) (retired) |
| **Difficulty** | Easy |
| **Category** | Digital forensics and incident response (DFIR) |
| **Evidence** | Five Windows event logs: Security, System, PowerShell, Windows Defender, Windows Firewall (`.evtx`) |
| **Tools** | Windows Event Viewer, Ubuntu on WSL, MITRE ATT&CK |
| **Completed** | 2027-01-01 |

## Executive summary

On March 27, 2023, the user `CyberJunkie` downloaded SharpHound, a tool that maps a company's Windows network, to the computer `DESKTOP-887GK2L`. Windows Defender detected it, but its quarantine attempts failed. Over the next 20 minutes, the user opened the firewall to a port commonly used by the Metasploit hacking framework, scheduled a script to run every day, and cleared the firewall log.

**Severity: high.** The activity combines a known hacking tool, weakened defenses and removed evidence. The logs do not show SharpHound running or any connection to an attacker. The main recommendation is to isolate the computer and establish whether the activity was authorized.

## Scenario

Forela-Security, a consultancy, supplied Windows event logs as a technical assessment for a junior DFIR role. The task was to use them to establish what the user `CyberJunkie` did on the computer.

## Timeline

All times are UTC on 2023-03-27. The screenshots show local time (UTC-7), so 7:37:09 AM is 14:37:09 UTC.

| Time | Event | Evidence |
|---|---|---|
| 14:36:45 | `CyberJunkie` clears the Security log | Security, event 1102 |
| 14:36:49 | `CyberJunkie` restarts the computer | System, event 1074 |
| 14:37:09 | First recorded `CyberJunkie` logon | Security, event 4624 |
| 14:42:34 | Defender detects SharpHound | Defender, event 1116 |
| 14:42:48 | Quarantine attempts fail | Defender, event 1117 |
| 14:44:43 | Firewall rule `Metasploit C2 Bypass` added | Firewall, event 2004 |
| 14:50:03 | Audit policy changed | Security, event 4719 |
| 14:51:21 | Scheduled task `HTB-AUTOMATION` created | Security, event 4698 |
| 14:58:33 | MD5 hash taken of the scheduled script | PowerShell, event 4104 |
| 15:01:56 | `CyberJunkie` clears the firewall log | System, event 104 |

## Findings

### 1. The user logged on at the computer

The first recorded logon for `CyberJunkie` was at 14:37:09. It was logon type 2 (interactive), which means a sign-in at the computer itself, not over the network.

This is the first logon in the **surviving** records. The same user cleared the Security log about 24 seconds earlier and then restarted the computer, so earlier logons are missing.

![Security log showing the CyberJunkie logon](https://github.com/user-attachments/assets/980f86f7-4734-4d2d-8d34-d92fd211e85d)

### 2. SharpHound was downloaded and not successfully quarantined

Defender flagged `SharpHound-v1.1.0.zip` in the user's Downloads folder as a high-severity hacking tool. SharpHound collects data for BloodHound, which finds routes to higher privileges in Active Directory. The alert also recorded a GitHub download address, which shows where the file came from.

![Defender detection naming SharpHound](https://github.com/user-attachments/assets/d1f24668-5384-4ba9-8b5b-de2678eb5f35)

![Defender record of the file path and download source](https://github.com/user-attachments/assets/d003759d-1944-4081-8596-c90ee928562b)

Defender's action was **Quarantine**, but both attempts returned error `0x80508023`: the file could not be found. The logs do not show whether it had been moved, deleted or extracted.

![Quarantine action with its error code](https://github.com/user-attachments/assets/ff2186e3-4014-4fd8-8168-720a62d8192e)

### 3. The firewall was opened for a likely command-and-control port

Two minutes after the detection, `CyberJunkie` added a rule through the Windows management console:

| Setting | Value |
|---|---|
| **Name** | `Metasploit C2 Bypass` |
| **Direction** | Outbound (`2`) |
| **Action** | Allow (`3`) |
| **Protocol and port** | TCP, remote port 4444 |
| **Applies to** | Any program and any remote address |

Port 4444 is the default for many Metasploit payloads. Together with the rule's name, this indicates an intent to let a payload connect out to a command server.

![Firewall rule name](https://github.com/user-attachments/assets/906b2309-928d-4465-b8f0-92bfb2c1ba1f)

![Firewall rule direction and protocol](https://github.com/user-attachments/assets/34cda399-5476-4462-8157-185cf1d87d16)

### 4. The audit policy was changed

Success auditing was turned **on** for `Other Object Access Events`. This added logging instead of removing it, and it covers scheduled task activity. The task created 78 seconds later was therefore recorded.

The event names the computer's system account, not a person, so linking it to `CyberJunkie` relies on the timing.

![Audit policy change](https://github.com/user-attachments/assets/75c36a75-b7aa-49ab-93d1-906595b4a4a3)

### 5. A script was scheduled to run every day

`CyberJunkie` created the task `HTB-AUTOMATION`, set to run daily at 09:00 local time:

```
Command:   C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1
Arguments: -A cyberjunkie@hackthebox.eu
```

A scheduled task stays in place after a restart, so it is a common way to keep access. Scheduling a script from a user's Desktop is unusual for legitimate software.

The task was created under Logon ID `0x25F28`, the same ID as the 14:37:09 logon. This ties it to that session.

![Scheduled task name and logon ID](https://github.com/user-attachments/assets/1df68c8d-8282-4f40-9791-99beda1f0a75)

![Script run by the task](https://github.com/user-attachments/assets/36cb4450-7f7b-4bf4-9928-751b68a63b8a)

![Arguments passed to the script](https://github.com/user-attachments/assets/4e40ad34-4355-4d1e-bfa1-cf26588f94f5)

### 6. PowerShell was used to hash the script

Seven minutes later, the user took the MD5 hash of the same script. Hashing is harmless by itself, but it shows the script was on the Desktop at that time. PowerShell also logged the result, which can be used to search for the file elsewhere.

```
Get-FileHash -Algorithm md5 .\Desktop\Automation-HTB.ps1
MD5: 36E606E249065E2BDFCA950DBB549C63
```

![PowerShell command recorded by script block logging](https://github.com/user-attachments/assets/93781c36-7e6c-43bb-a78e-a820b8d6d656)

### 7. Logs were cleared

`CyberJunkie` cleared two logs that day: Security at 14:36:45, and the firewall log at 15:01:56. The second held the record of the `Metasploit C2 Bypass` rule:

```
Microsoft-Windows-Windows Firewall With Advanced Security/Firewall
```

The supplied firewall log still contains the rule, which suggests that copy was saved before the log was cleared.

![System log showing the firewall log was cleared](https://github.com/user-attachments/assets/70b02b3b-996f-459f-b1e9-3ea427e916d7)

## Limitations

- The logs do not show SharpHound running, any connection on port 4444, or the scheduled script running.
- Windows normally allows outbound traffic by default, so the firewall rule shows intent but may not have been needed for a connection to succeed.
- `Automation-HTB.ps1` was not supplied, so its purpose is unknown.
- The task names the `.ps1` file directly instead of `powershell.exe`, so it may not have run as intended.
- The logs identify the account, not the person using it. The task's description is "practice", so authorized testing is possible and should be confirmed.
- This report covers March 27 only. The logs also hold security events from earlier that month, which need a separate review.

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| File | `C:\Users\CyberJunkie\Downloads\SharpHound-v1.1.0.zip` | Flagged by Defender |
| File | `C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1` | Script run by the scheduled task |
| MD5 | `36E606E249065E2BDFCA950DBB549C63` | `Automation-HTB.ps1` |
| Scheduled task | `\HTB-AUTOMATION` | Daily at 09:00 local time |
| Firewall rule | `Metasploit C2 Bypass` | Allows outbound TCP 4444 |
| Account | `DESKTOP-887GK2L\CyberJunkie` | Performed the activity |

## MITRE ATT&CK mapping

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Command and Control | Ingress Tool Transfer | T1105 | SharpHound downloaded |
| Defense Impairment | Disable or Modify System Firewall: Windows Host Firewall | T1686.003 | `Metasploit C2 Bypass` rule |
| Execution, Persistence, Privilege Escalation | Scheduled Task/Job: Scheduled Task | T1053.005 | `HTB-AUTOMATION` created |
| Defense Impairment | Disable or Modify Tools: Clear Windows Event Logs | T1685.005 | Security and firewall logs cleared |

These are the current ATT&CK IDs. T1686 and T1685.005 replaced T1562.004 and T1070.001 in 2026.

## Recommendations

**Contain and recover**

- Isolate the computer, and preserve its disk and remaining logs before changing anything.
- Ask the user and their manager whether this was authorized testing.
- If it was not, disable the account, then remove the firewall rule and scheduled task after collecting them as evidence.
- Collect `Automation-HTB.ps1` for analysis, and search other computers for its hash and for SharpHound.
- Check network logs for outbound TCP 4444 traffic from this computer.

**Prevent it**

- Remove local administrator rights from everyday accounts. They are needed to change the firewall and clear the Security log.
- Allow only approved programs and scripts to run, and restrict downloads of known hacking tools.
- Manage firewall and audit settings centrally so that users cannot change them.

**Detect it next time**

- Send logs to a central system as they are written, so clearing them locally does not remove the evidence.
- Alert whenever a log is cleared (Security event 1102, System event 104).
- Alert on Defender event 1117 with an error code, because the threat may still be present.
- Alert on new firewall rules (event 2004) and on scheduled tasks (event 4698) that run from user folders.

## What I learned

- **Different logs answer different questions.** No single log told the whole story. I had to combine five to follow the user from logon to log clearing.
- **Details are inside the event.** Event Viewer's list did not show the username I was filtering for. It was under New Logon in each event.
- **An action is not a result.** Defender recorded "Quarantine", but the error code showed it had failed.
- **Clearing a log leaves a trace.** Windows recorded which log was cleared, when, and by which account.
