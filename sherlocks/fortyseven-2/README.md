# FortySeven-2: malware analysis

| | |
|---|---|
| **Source** | Hack The Box Sherlock (active as of 2026-12-29) |
| **Difficulty** | Very Easy |
| **Category** | Malware Analysis |
| **Evidence** | One Windows executable |
| **Tools** | PeStudio, ILSpy, VirtualBox |
| **Completed** | 2026-12-29 |

## Executive summary

`04122023.exe` is a small .NET backdoor that gives an attacker remote command-line access to a Windows computer. It connects to `185.243.113[.]187` on port 443, identifies the victim, then runs any command the server sends and returns the output. The user sees no window. Its SHA-256 hash is listed in Knownsec 404's report on Asyncshell, a tool used by the espionage group Mysterious Elephant (APT-K-47).

Although it uses the normal HTTPS port, its traffic is not encrypted, which gives defenders a clear way to detect it.

## Scenario

A malware sample linked to Mysterious Elephant was provided for analysis. The task is to establish how it operates and what it can do.

## Method and limits

- The sample was examined in an isolated Windows 11 virtual machine with its network disconnected.
- This was static analysis only. The sample was never run, so this report describes what the code is written to do, not observed activity on a victim.

## How it works

1. **Connect:** opens a TCP connection to `185.243.113[.]187:443`.
2. **Identify:** sends identification data about the victim.
3. **Wait:** listens for a command from the server.
4. **Run:** executes the command in a hidden `cmd` or PowerShell process.
5. **Report:** sends the command and its output back, then waits for the next one.
6. **End or retry:** `exit` ends the command session. If the connection fails, it waits 2 to 8 seconds and tries again, up to 50 attempts in total.

## Findings

### 1. The sample is a known espionage tool

The SHA-256 hash matches an indicator published by Knownsec 404 for Asyncshell. The use of unencrypted TCP with `cmd` and PowerShell support is consistent with the version the report calls v1.

Evidence: <img width="868" height="426" alt="overview-pestudio" src="https://github.com/user-attachments/assets/d903d2aa-227d-42f8-948a-b0f10ceea7a7" /> ; [Knownsec 404 report](https://medium.com/@knownsec404team/unveiling-the-past-and-present-of-apt-k-47-weapon-asyncshell-5a98f75c2d68)

### 2. It is a small, unprotected .NET program

The file is 12,800 bytes, 32-bit and written in C#. Its original name is `04122023.exe`. The code is not obfuscated, so its class and method names are readable.

The compiler timestamp is 2084-05-12 10:09:17 UTC. A future date cannot be genuine, so it was not used to date the sample.

Evidence: <img width="868" height="426" alt="overview-pestudio" src="https://github.com/user-attachments/assets/70a8f3f0-d183-4ef4-a7be-2e44dd4c438c" />,

<img width="873" height="388" alt="task1-original-filename" src="https://github.com/user-attachments/assets/9a4c41d2-3210-4dac-acd5-c874b8f4509c" />, 

<img width="864" height="409" alt="task2-compiler-stamp" src="https://github.com/user-attachments/assets/124ec6da-2952-46aa-9aa7-1ddea4c7025f" />

### 3. The attacker's server is hard-coded

The address `185.243.113[.]187` and port 443 are written directly in the `Client` class. The program uses a plain `TcpClient` and `NetworkStream` with no TLS, so commands and output cross the network unencrypted.

Evidence: <img width="731" height="216" alt="code-server-address" src="https://github.com/user-attachments/assets/89a01dd6-dd4b-4ad9-9e6a-4cce7144cd9e" />, 

<img width="556" height="307" alt="code-connect" src="https://github.com/user-attachments/assets/cff13c81-4918-4891-87ac-7796ee5ff2a6" />

### 4. It runs any command the attacker sends

Any text other than `exit` is executed with `cmd /c`, or with PowerShell if the command begins with `powershell`. The process has no window, and its output and errors are captured and sent back to the server.

PeStudio's two flagged imports, `Run` and `set_UseShellExecute`, pointed to this behavior before the code was reviewed.

Evidence: <img width="442" height="57" alt="task5-flagged-imports" src="https://github.com/user-attachments/assets/33a24978-24b4-43fa-9c1a-6d7b7ac95068" />,

<img width="625" height="159" alt="code-command-loop" src="https://github.com/user-attachments/assets/7da5977d-02ee-4c5d-90f3-1a0c775e804f" />,

<img width="633" height="295" alt="code-execute-command" src="https://github.com/user-attachments/assets/314c3c20-d810-4528-8f6f-6a63d8989b4c" />

### 5. It identifies the victim

After connecting, it calls `SendIdentificationDataAsync` before accepting commands. The program also imports functions that read the user name and computer name, which are the likely contents. The body of this method was not reviewed.

Evidence: <img width="556" height="307" alt="code-connect" src="https://github.com/user-attachments/assets/39e60bc3-a729-49b3-9a31-cbcfe7e1cfcf" />

### 6. It does not persist by itself

The reviewed startup and connection code contains nothing that would restart the program after a reboot. An attacker could still add persistence by sending a command.

Evidence: <img width="609" height="189" alt="code-main" src="https://github.com/user-attachments/assets/105300ef-8744-4858-b758-600acc450971" />,

<img width="556" height="307" alt="code-connect" src="https://github.com/user-attachments/assets/d4f0c344-3d10-4ab2-9efc-dbed8c8d0023" />

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| SHA-256 | `5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4` | Sample |
| File name | `04122023.exe` | Original file name |
| IP and port | `185.243.113[.]187:443` | Command server, TCP without TLS |
| Network text | `Command: ` followed by `Output:` | Format of each reply to the server |

## MITRE ATT&CK mapping

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Execution | Windows Command Shell | T1059.003 | Commands run with `cmd /c` |
| Execution | PowerShell | T1059.001 | Used when a command begins with `powershell` |
| Defense Evasion | Hidden Window | T1564.003 | `CreateNoWindow = true` |
| Discovery | System Owner/User Discovery | T1033 | Imports `get_UserName` (likely use) |
| Discovery | System Information Discovery | T1082 | Imports `get_MachineName` (likely use) |
| Command and Control | Non-Application Layer Protocol | T1095 | Commands sent over raw TCP |

## Recommendations

**Contain and recover**

- Search all endpoints for the hash, and network logs for `185.243.113[.]187`.
- Isolate any match and preserve its memory and disk before rebuilding it.
- Reset credentials used on affected machines. The attacker could run any command available to that user.

**Prevent it**

- Allow only approved programs to run.
- Block the server address, and limit direct outbound connections by sending web traffic through a proxy.

**Detect it next time**

- Alert on traffic to port 443 that is not TLS.
- Alert on repeated connections to one address a few seconds apart.
- Use EDR to flag an unknown program that starts `cmd.exe` or `powershell.exe` while holding a network connection.
- Search captured traffic for the `Command:` and `Output:` reply format.

## What I learned

This lab introduced me to several new tools. I learned how to:

- Build an isolated virtual machine and handle a live sample safely.
- Use PeStudio to assess a file without running it.
- Use ILSpy to read a .NET program's code and confirm what its imports suggested.
- Match a sample's hash to published threat intelligence.

