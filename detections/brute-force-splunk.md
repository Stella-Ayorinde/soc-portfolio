# Detecting Brute Force in Splunk (Home Lab)

## Summary
I simulated a password-guessing attack from Kali Linux against my lab domain controller, then detected it in Splunk using Windows Security logs and built a scheduled alert. The attack produced 12 failed logons followed by a successful one in about 0.05 seconds, from a single source IP. Splunk identified it as a brute force followed by a successful logon (MITRE ATT&CK T1110.001).

## Lab Setup
| Host | Role | IP |
|---|---|---|
| DC01 | Windows Server 2019 domain controller (soclab.local), Splunk Universal Forwarder | 192.168.50.10 |
| WS01 | Windows 11 workstation, Sysmon, Universal Forwarder | 192.168.50.20 |
| SPLUNK01 | Ubuntu Server, Splunk Enterprise (indexes: wineventlog, sysmon) | 192.168.50.30 |
| Kali | Attacker | 192.168.50.132 |

Full build: [Home Lab](../home-lab/README.md)

## The Attack
- **Tool:** NetExec (`nxc`) over SMB (port 445). Hydra's SMB module only supports SMBv1, which modern Windows disables.
- **Target:** domain user `a.musa`, authenticating against DC01.
- **Password list:** 12 common passwords plus the user's real password at the end.

```bash
nmap -p 445 192.168.50.10
nxc smb 192.168.50.10 -u a.musa -p password.txt -d soclab.local
```

Result: 12 × `STATUS_LOGON_FAILURE`, then `[+]` (password found).

![Kali brute force](../home-lab/16-kali-bruteforce.png)

## What the Logs Showed
| Event ID | Meaning | Key fields |
|---|---|---|
| 4625 | Failed logon | Account a.musa, Logon Type 3 (network), Source 192.168.50.132 |
| 4624 | Successful logon | Account a.musa, Logon Type 3, Source 192.168.50.132 |

**Timeline of one attack run (3 Dec 2026, UTC+1):**
| Time | Event |
|---|---|
| 11:23:38.731 | First failed logon (4625) from 192.168.50.132 |
| 11:23:38.731 – .773 | 12 failed logons |
| 11:23:38.780 | Successful logon (4624) from the same IP |

Twelve passwords tried and one success in about **0.05 seconds**: far too fast for a person, which shows an automated tool.

Across all test runs, Splunk recorded **62 failed** and **3 successful** logons for a.musa from 192.168.50.132.

## Detection Searches (SPL)
**A. Failed logons by source**
```
index=wineventlog EventCode=4625 host=DC01
| stats count by Source_Network_Address, Account_Name, Logon_Type
```

**B. Brute force followed by success (the key detection)**
```
index=wineventlog host=DC01 (EventCode=4625 OR EventCode=4624) Account_Name=a.musa
| stats count(eval(EventCode=4625)) as failed, count(eval(EventCode=4624)) as success, values(Source_Network_Address) as src_ip by Account_Name
| where failed > 10 AND success > 0
```

![Brute force detected](../home-lab/17-splunk-bruteforce-detected.png)

**C. Timeline**
```
index=wineventlog host=DC01 (EventCode=4625 OR EventCode=4624) Account_Name=a.musa
| table _time, EventCode, Logon_Type, Source_Network_Address
| sort _time
```

## The Alert
```
index=wineventlog EventCode=4625 earliest=-5m
| stats count by Source_Network_Address, Account_Name, host
| where count >= 10
```
| Setting | Value |
|---|---|
| Name | Brute force – 10+ failed logons from one source |
| Schedule | Every 5 minutes (cron `*/5 * * * *`) |
| Trigger | Number of results > 0 |
| Severity | High |

The 5-minute look-back matches the 5-minute schedule, so every minute is checked once: no gaps and no duplicate alerts. Maximum time to detect is about 5 minutes.

**Validation:** running the alert search straight after an attack returned the attacking IP, the account and the host. The alert is enabled and scheduled. **Open item:** confirm the scheduled run records a fired event in Splunk's triggered-alert history.

![Alert enabled](../home-lab/18-splunk-alert-enabled.png)

## Analyst Response (what I would do)
1. **Verdict:** True Positive: brute force with a successful logon (T1110.001 → T1078.002).
2. **Contain:** reset the account password (done in the lab), block the source IP, and check whether the account has MFA.
3. **Scope:** search for any other successful logons from 192.168.50.132, and everything the account did after the 4624 (processes, new accounts, group changes).
4. **Escalate** to L2 because the attacker logged in successfully.

## Tuning and False Positives
- Users mistyping passwords: rarely 10+ times in 5 minutes.
- Service accounts with an old saved password: can fail repeatedly, so identify them and handle them separately rather than raising the threshold for everyone.
- Vulnerability scanners: exclude by source IP only after confirming they are authorised.

## Lessons Learned
- **Choose the right tool for the protocol:** Hydra's SMB module needs SMBv1, so NetExec was used.
- **Suspended VMs cause timeouts:** WS01 had been suspended and SMB logins timed out; attacking the DC directly avoided the dependency.
- **Clock accuracy matters:** DC01's clock drifted after a suspend, so events were filed at the wrong time and missed by time-based searches. Fixed by correcting the time and enabling time sync.
- **Know your time zones:** Splunk on Ubuntu displayed UTC while Windows showed UTC+1, which made a 1-hour gap that was only a display difference.
- **4625 has two account names:** the Subject (often `-`) and the account the logon failed for, so `stats by Account_Name` returns both.
- **Keyboard layouts can corrupt test data:** a UK layout turned `@` into `"` in the password list.

## MITRE ATT&CK
| Technique | ID |
|---|---|
| Brute Force: Password Guessing | T1110.001 |
| Valid Accounts: Domain Accounts | T1078.002 |
| Network Service Discovery (nmap) | T1046 |

## Next Steps
- Confirm the scheduled alert's fired-event history.
- Add a password-spraying detection (one source, many accounts).
- Add an always-on alert for additions to Domain Admins (4728).
