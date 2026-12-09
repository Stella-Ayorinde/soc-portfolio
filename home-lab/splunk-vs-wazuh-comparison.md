# Splunk vs Wazuh — Detection Comparison (Home Lab)

I ran the same attacks against the same Windows endpoints while **two SIEMs watched at
once** — Splunk and Wazuh — to compare how each one detects. This write-up records what I
saw and what I learned about where each tool fits.

## The one-line difference

**Splunk gives you raw power and you build the detections; Wazuh gives you detections out
of the box.**

- **Splunk** — a log management and analytics platform. It indexes machine data and lets
  you search it with SPL. It becomes a SIEM when you point security logs at it and write
  your own searches, alerts and dashboards. In my lab, events reached Splunk through the
  **Universal Forwarder** on DC01 and WS01.
- **Wazuh** — a free, open-source **SIEM + EDR**. A lightweight **agent** on each endpoint
  collects logs, monitors files and sends everything to the manager, which runs it against
  thousands of **built-in rules** with severity levels, MITRE ATT&CK mapping, File Integrity
  Monitoring and active response already included.

## My lab setup

Both tools watched DC01 and WS01 at the same time.

**Splunk side**
- Universal Forwarder on DC01 and WS01 → SPLUNK01 (indexes: `wineventlog`, `sysmon`)
- Detections written by hand in SPL
- A scheduled alert I built myself for brute force (a spike of 4625 failed logons)

**Wazuh side**
- Wazuh agent on DC01 and WS01 → Wazuh manager
- Built-in rules, the MITRE ATT&CK module, and FIM (syscheck) on `C:\FIM-Test` (files + registry)

**Activity I generated** (Atomic Red Team + manual commands)

| Activity | MITRE | Windows Event |
| --- | --- | --- |
| Account creation (`net user`) | T1136.001 | 4720 |
| Scheduled task creation | T1053.005 | 4698 |
| PowerShell execution / script block | T1059.001 | 4104 |
| Password brute force / failed logons | T1110 | 4625 |
| File create / delete + registry change | — | Sysmon 11 / 13 |

## Side-by-side detection results

| Activity (MITRE) | Event | Splunk | Wazuh |
| --- | --- | --- | --- |
| Account creation (T1136.001) | 4720 | Detected — after I wrote the SPL search | Detected — built-in rule, auto-tagged with MITRE |
| Scheduled task (T1053.005) | 4698 | Detected via SPL | Detected — built-in rule |
| PowerShell script block (T1059.001) | 4104 | Detected (PowerShell channel indexed) | **Not detected** — agent wasn't reading the PowerShell Operational channel (off by default) |
| Brute force (T1110) | 4625 | Detected — I built and scheduled the alert myself | Not tested here — Wazuh ships a built-in brute-force rule, but I ran this test in Splunk only |
| File add/delete + registry change | Sysmon 11/13 | Possible, but needs Sysmon fed in + a custom search | Detected natively by FIM, files + registry, in real time |

In Splunk the events were all *there*, but nothing became a "detection" until I wrote the
search. In Wazuh, the same activity arrived already flagged, rated and mapped — except
PowerShell, which its agent wasn't watching by default.

## Key differences

1. **Out-of-the-box detection** — Wazuh flagged account creation immediately, with a severity
   level and a MITRE technique ID attached, no setup. In Splunk I saw the raw events, but
   nothing was a detection until I wrote the SPL and built the alert. *Wazuh = fast
   time-to-value; Splunk = you define exactly what a detection is.*
2. **File Integrity Monitoring** — built into Wazuh (syscheck); I watched it catch file and
   registry changes on `C:\FIM-Test` in real time. Splunk has no native FIM — you feed it
   Sysmon (11 for files, 13 for registry) and write searches to approximate it.
3. **MITRE ATT&CK mapping** — automatic in Wazuh. In my Splunk build I mapped by hand
   (Splunk Enterprise Security adds this, but it's a paid add-on I didn't run).
4. **Query and analytics power** — Splunk's home turf. SPL (`stats`, `timechart`, `dc()`,
   `eval`, `rare`, `top`…) is far stronger for ad-hoc investigation, correlation across huge
   volumes, and custom dashboards. Wazuh's search is lighter.
5. **Alerting model** — Splunk: scheduled searches that alert on a condition (I used
   `earliest=-5m` with a 5-minute cron). Wazuh: rules fire automatically by level and can
   trigger active response (e.g. block an IP) with nothing to write.
6. **Cost and licensing** — Splunk is licensed by data volume (expensive at scale, capped
   free tier). Wazuh is fully open-source and free.

## Which is better?

Neither is simply better — they do different jobs, and in the real world they're often used
together.

- **Wazuh** shines as the endpoint layer: agent visibility, FIM, built-in rules, MITRE
  mapping, active response, no licensing cost.
- **Splunk** shines as the analytics brain: hard questions across large, varied data, custom
  correlation, and SOC-wide dashboards.

A common pattern is an endpoint/EDR tool feeding a central analytics SIEM — e.g. Wazuh (or a
commercial EDR) handling endpoints while Splunk does enterprise-wide search and reporting.

## Honest limitations of this comparison

- A small home lab, not production scale — this compares capability and behaviour, not
  performance at volume.
- My Splunk build is the free Enterprise trial **without** Enterprise Security, so some things
  Splunk can do (built-in MITRE mapping, prebuilt detections) weren't in play.
- Wazuh's PowerShell (4104) visibility depends on adding the PowerShell Operational channel to
  the agent config — default vs configured matters.
- Evidence was captured across sessions: Atomic Red Team validation in Splunk, and Windows
  events + FIM in Wazuh.
