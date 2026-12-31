# SOC Investigations

Hands-on incident investigations, written up the way I would hand them over in a SOC: what happened, how I know, and what to do about it.

I'm starting with [Hack The Box Sherlocks](https://www.hackthebox.com/), which are defensive labs built around evidence from simulated incidents.

## Investigations

| # | Investigation | Difficulty | Focus | Tools | Status |
|---|---|---|---|---|---|
| 1 | [Brutus](sherlocks/brutus/README.md) | Very Easy | Linux authentication logs, SSH brute force | WSL, grep, `utmp.py`, MITRE ATT&CK | Published |
| 2 | [CincoDeTiburon](sherlocks/cincodetiburon/README.md) | Very Easy | Network traffic analysis | Wireshark | Write-up pending retirement |
| 3 | [FortySeven-2](sherlocks/fortyseven-2/README.md) | Very Easy | Static malware analysis | PeStudio, isolated Windows VM | Write-up pending retirement |
| 4 | [Bumblebee](sherlocks/bumblebee/README.md) | Easy | Web logs and database analysis, credential theft | SQL, DB Browser for SQLite, WSL, MITRE ATT&CK | Published |

**Status key**

- **In progress:** I'm still investigating.
- **Published:** the full report is available.
- **Write-up pending retirement:** I've finished it, but the lab is still active. Hack The Box only allows solutions to be shared after a lab retires.

## What each report covers

1. Executive summary
2. Timeline of events
3. Findings, each backed by evidence
4. Indicators of compromise
5. MITRE ATT&CK mapping
6. Detection and response recommendations
7. What I learned

## How I work

- I investigate each lab myself before turning to walkthroughs or other help.
- Every finding points to the log entry or command output behind it.
- I use Claude (AI) to help organize my notes and draft reports. I do the investigating and review each report before publishing it.
- Evidence files are not stored in this repo.

## Repo layout

```
sherlocks/<name>/README.md      Investigation report
sherlocks/<name>/images/        Screenshots used in the report
templates/                      Report template
```
