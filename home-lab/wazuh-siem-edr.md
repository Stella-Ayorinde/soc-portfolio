# Wazuh SIEM + EDR — Home Lab Deployment

I deployed **Wazuh** (an open-source SIEM + EDR) in my home lab, enrolled agents on a Windows
domain controller and workstation, and used it to monitor events and file integrity in real
time.

> **Lab:** `soclab.local` domain — DC01 (Windows Server 2019) and WS01 (Windows 11), both
> running the Wazuh agent and reporting to a Wazuh manager deployed from the official OVA.

---

## 1. Wazuh dashboard

The Wazuh manager up and running, showing the security overview for my monitored endpoints.

![Wazuh dashboard overview](22-wazuh-dashboard.png)

---

## 2. Agents enrolled and active

I installed the Wazuh agent on DC01 and WS01. Both report to the manager and show as
**Active**, so their telemetry is flowing in.

![Wazuh agents DC01 and WS01 active](23-wazuh-agents.png)

---

## 3. File Integrity Monitoring (FIM)

I enabled FIM (syscheck) on a monitored path in real-time mode. File changes generated FIM
alerts immediately, showing the path, the action and the file details — covering both files
and the Windows registry, which Splunk has no native equivalent for.

![Wazuh File Integrity Monitoring alert](24-wazuh-fim.png)

---

## What this demonstrates

- Standing up a Wazuh manager and enrolling Windows agents across a domain.
- Using Wazuh as a combined **SIEM + EDR** with **built-in rules** and **MITRE ATT&CK
  mapping** — detections that work out of the box.
- Configuring **File Integrity Monitoring** in real time.
- Understanding where Wazuh fits next to a log-analytics SIEM like Splunk — see my
  [Splunk vs Wazuh comparison](../detections/splunk-vs-wazuh-comparison.md).

---

*Screenshots are from my own lab. Company and colleague names are kept out of all portfolio
material.*
