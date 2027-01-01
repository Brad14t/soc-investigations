# SOC Investigations

Hands-on incident investigations, written up the way I would hand them over in a SOC: what happened, how I know, and what to do about it.

I'm starting with [Hack The Box Sherlocks](https://www.hackthebox.com/), which are defensive labs built around evidence from simulated incidents.

## Investigations

| # | Investigation | Difficulty | Focus | Tools | Status |
|---|---|---|---|---|---|
| 1 | [Brutus](sherlocks/brutus/README.md) | Very Easy | Linux authentication logs, SSH brute force | WSL, grep, `utmp.py`, MITRE ATT&CK | Published |
| 2 | [CincoDeTiburon](sherlocks/cincodetiburon/README.md) | Very Easy | Network traffic analysis | Wireshark | Published |
| 3 | [FortySeven-2](sherlocks/fortyseven-2/README.md) | Very Easy | Static malware analysis | PeStudio, isolated Windows VM | Published |
| 4 | [Bumblebee](sherlocks/bumblebee/README.md) | Easy | Web logs and database analysis, credential theft | SQL, DB Browser for SQLite, WSL, MITRE ATT&CK | Published |
| 5 | [LogJammer](sherlocks/logjammer/README.md) | Easy | Windows event logs, defense tampering | Event Viewer, WSL, MITRE ATT&CK | Published |

## Cybersecurity news

Short entries on the security news I follow and what it means for a SOC. All entries are in [`news/`](news/).

- [2027-01-01](news/2027-01-01.md): d0wnp0ur iOS exploit kit, AI-powered pentesting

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
news/YYYY-MM-DD.md              Daily cybersecurity news
templates/                      Report template
```
