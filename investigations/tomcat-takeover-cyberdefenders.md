# Tomcat Takeover — Network Forensics Write-Up (CyberDefenders)

**Lab:** Tomcat Takeover (CyberDefenders, Network Forensics, Easy) · **Tool:** Wireshark

A suspicious file was found on a company web server. I was given a packet capture (PCAP)
of the server's traffic and tasked with reconstructing what happened.

**Verdict: confirmed compromise.** By analysing the capture I traced a complete attack
chain — an external attacker scanned the server, found an exposed Apache Tomcat Manager,
brute-forced its login, uploaded a malicious WAR file to gain code execution, and opened a
reverse shell back to their own machine.

---

## The attack chain

The capture shows a single external attacker (`14.0.0.120`, geolocating to **China**)
carrying out a full web-server takeover.

**1. Reconnaissance — port scan** *(MITRE T1595: Active Scanning)*
A burst of requests across many ports from `14.0.0.120` — the classic pattern of a scan.
This exposed open port **8080**, the Apache Tomcat web/admin service.

**2. Discovery — directory enumeration** *(MITRE T1595.003)*
Using **gobuster**, the attacker brute-forced directories and files to map the server and
find an administrative interface.

**3. Discovery — admin panel found**
The enumeration uncovered the Tomcat Manager at **`/manager`** — the panel that lets an
authenticated user deploy applications to the server.

**4. Credential Access — brute-forced login** *(MITRE T1110: Brute Force)*
Many login attempts against `/manager` succeeded with weak default credentials:
**`admin:tomcat`**.

**5. Execution / Persistence — malicious WAR upload** *(MITRE T1505.003: Web Shell)*
With admin access, the attacker used Tomcat Manager's deploy feature to upload a malicious
web application, **`JXQOZY.war`**, giving them code execution on the server.

**6. Command & Control — reverse shell** *(MITRE T1071 / reverse shell)*
The deployed WAR opened a **reverse shell** back to the attacker at **`14.0.0.120:443`**
(port 443 blends in with normal HTTPS traffic), handing over interactive control.

---

## Indicators of Compromise (IOCs)

| Indicator | Value | Context |
| --- | --- | --- |
| Attacker IP | `14.0.0.120` | Source of scan, brute force and C2 (geo: China) |
| C2 callback | `14.0.0.120:443` | Reverse shell destination |
| Targeted service / port | Apache Tomcat on **8080** | Exposed web admin service |
| Enumeration tool | gobuster | Directory/file brute forcing |
| Admin interface | `/manager` | Tomcat Manager panel |
| Compromised credentials | `admin:tomcat` | Weak default creds, brute-forced |
| Malicious file | `JXQOZY.war` | Uploaded WAR web shell / reverse shell |

---

## Detection & response

How a SOC would catch and respond to each stage:

| Stage | How to detect it | Response |
| --- | --- | --- |
| Port scan | One source IP hitting many ports fast (IDS/firewall logs, `tcp.flags.syn == 1` bursts) | Block the source IP |
| gobuster enumeration | A flood of HTTP requests, many 404s, from one IP | Rate-limit / block; alert on enumeration |
| Brute force on `/manager` | Repeated HTTP 401 failures then a 200 success from one IP | Lock the account; enforce strong creds |
| WAR upload | A POST to Tomcat Manager deploying a `.war` | Treat as critical; isolate the host |
| Reverse shell (C2) | Unexpected outbound from the server to an external IP on 443 | Isolate host, block C2 IP, kill session |

**Immediate response for this incident:**
1. **Isolate** the Tomcat server from the network.
2. **Block** `14.0.0.120` inbound and outbound.
3. **Remove** the malicious `JXQOZY.war` and any deployed web shell.
4. **Rotate** the Tomcat Manager credentials (remove default `admin:tomcat`).
5. **Hunt** for any further activity or persistence left behind.

**Hardening to prevent recurrence:** don't expose Tomcat Manager to the internet, remove
default credentials, restrict `/manager` by IP, and keep Tomcat patched.

---

## Key takeaways

- I reconstructed a full web-server kill chain from a PCAP alone — scan → enumeration →
  brute force → web shell → reverse shell — using only Wireshark.
- The root causes were avoidable: **default credentials** (`admin:tomcat`) and an
  **internet-exposed Tomcat Manager**. Most real breaches start with basic misconfigurations.
- Port **443** for the C2 callback shows a "normal" port doesn't mean normal traffic —
  direction and context matter more than the port number.
- Mapping each step to **MITRE ATT&CK** (T1595 → T1110 → T1505.003 → T1071) turns a packet
  capture into a structured story an analyst can hand to a responder.

---

*Lab: [Tomcat Takeover on CyberDefenders](https://cyberdefenders.org/blueteam-ctf-challenges/tomcat-takeover/). Analysis performed in my own environment.*
