# Detection Validation with Atomic Red Team (Home Lab)

## Summary
I used Atomic Red Team to execute three attacker techniques against my lab Windows host (WS01) and confirmed my Splunk SIEM detected each one through the correct Windows event. This is detection validation (purple teaming): proving detections work rather than assuming they do. I snapshotted the VM first and reverted afterwards, and tested only my own lab.

## Environment
| Host | Role | IP |
|---|---|---|
| WS01 | Windows 11, Sysmon, Splunk Universal Forwarder | 192.168.50.20 |
| SPLUNK01 | Splunk Enterprise (indexes: wineventlog, sysmon) | 192.168.50.30 |

Full build: [Home Lab](../home-lab/README.md) · Tool: [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) by Red Canary

## Method
```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
Invoke-AtomicTest <TechniqueID> -TestNumbers <n>     # run
Invoke-AtomicTest <TechniqueID> -TestNumbers <n> -Cleanup   # undo
```

## Detections

### 1. Create Account (T1136.001) — Persistence
Created a local user account. Detected by **Event 4720**.
```
index=wineventlog host=WS01 EventCode=4720 | table _time, Account_Name, TargetUserName
```
The raw event shows the Subject (who created it) and the New Account (the created user). A weak default password was first rejected by the domain password policy — a control working as intended — so a compliant password was supplied via `-InputArgs`.

![T1136 detection](../home-lab/19-atomic-t1136.png)

### 2. Scheduled Task (T1053.005) — Persistence / Execution
Created a scheduled task named "spawn". Detected by **Event 4688** (process creation with command line).
```
index=wineventlog host=WS01 EventCode=4688 schtasks | table _time, New_Process_Name, Process_Command_Line
```
The command line captured the full intent: `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe`.

![T1053 detection](../home-lab/20-atomic-t1053.png)

### 3. PowerShell (T1059.001) — Execution
Ran a PowerShell command. Detected by **Event 4104** (PowerShell script block logging).
```
index=wineventlog host=WS01 EventCode=4104 | table _time, Message
```

![T1059 detection](../home-lab/21-atomic-t1059.png)

## MITRE ATT&CK
| Technique | ID | Tactic |
|---|---|---|
| Create Account: Local Account | T1136.001 | Persistence |
| Scheduled Task | T1053.005 | Execution / Persistence |
| PowerShell | T1059.001 | Execution |

## Lessons Learned
- Test detections, don't assume them — running the technique and finding the event is proof the control works.
- A blocked attack is also a detection (the password policy stopping the weak-password account creation).
- When a parsed field is blank, read the raw event; the detail is still there.
- Corroborate across log sources (the scheduled task was clearest in 4688, not Sysmon).
- Work safely: snapshot before, clean up each test, revert after, and only test systems you own.
