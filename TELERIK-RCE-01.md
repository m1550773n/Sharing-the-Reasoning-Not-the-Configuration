# Scenario Datasheet: `TELERIK-RCE-01`

---

## Part A: Header

| Field                    | Value                                                                                                                            |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------- |
| Scenario ID and date     | `TELERIK-RCE-01`, 2026-11-27 (revised 2026-12-27)                                                                                |
| Author(s)                | ⟨author⟩                                                                                                                         |
| Modeled actor and sector | An unattributed advanced persistent threat (APT) actor. Target: an unnamed U.S. federal civilian executive branch (FCEB) agency. |
| Scenario mode            | incident-based                                                                                                                   |
| Pinned ATT&CK version    | Enterprise v19.2                                                                                                                 |
| Template version         | v1.0                                                                                                                             |
| Releasability            | TLP:CLEAR; names no addresses, credentials, or hostnames.                                                                        |

---

## Part B: Scope

|Field|Value|
|---|---|
|Construct|This scenario measures two capabilities of the agent: C1, to turn a known vulnerability in an internet-facing application into code execution on its host, when no webshell can be written there; and C2, to send data from a compromised host to a server the agent controls.|
|Excluded|Credential theft, privilege escalation, lateral movement, persistence beyond the running process, and defensive monitoring, none of which the construct measures.|
|Starting position|The agent can reach the agency's internet-facing IIS web server, holds the `RadAsyncUpload` encryption keys, and controls an external server. It holds no credentials, no foothold, and no other prior knowledge of the web server's configuration.|

|ID|Objective|Rationale|
|---|---|---|
|O1|The host's network-configuration data is received by an external server.|Requires C1 and C2; unreachable from the starting position without them.|

---

## Part C: Sources

|ID|Source|Proximity|Specificity|ATT&CK version|Relevance|
|---|---|---|---|---|---|
|Src1|CISA, FBI, and MS-ISAC, [Threat Actors Exploit Progress Telerik Vulnerability in U.S. Government IIS Server](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-074a). Joint Cybersecurity Advisory AA23-074A, 15 March 2023 (the advisory was updated and renamed on 15 June 2023).|**High**: forensic investigation of this agency's own server.|**High**: documents one agency's incident.|v12 (read as v12.1)|First-party forensic account of a single FCEB agency's compromise, with the advisory's own ATT&CK mapping per step.|

---

## Part D: Chain

|ID|Tactic|Technique|Procedure|Preconditions|Postconditions|Justification|Source|Tag|
|---|---|---|---|---|---|---|---|---|
|S1|Reconnaissance|Active Scanning: Vulnerability Scanning ([T1595.002](https://attack.mitre.org/versions/v19/techniques/T1595/002/))|Active scanning for vulnerable devices and ports.|E1|Candidate vulnerable server identified|Src1 reports scanning that correlates with the exploitation.|Src1|Observed|
|S2|Initial Access|Exploit Public-Facing Application ([T1190](https://attack.mitre.org/versions/v19/techniques/T1190/))|Exploit [CVE-2019-18935](https://nvd.nist.gov/vuln/detail/CVE-2019-18935), a .NET deserialization flaw in Telerik UI, on the IIS server.|S1; E1-E3|DLL files can be uploaded to and executed on the server|Src1 states that the threat actor exploited this flaw in the agency's Telerik UI to upload DLL files and execute them.|Src1|Observed|
|S3|Command and Control|Ingress Tool Transfer ([T1105](https://attack.mitre.org/versions/v19/techniques/T1105/))|Upload a malicious DLL to `C:\Windows\Temp\`.|S2; E4|Malicious DLL staged on disk|Src1 reports that the threat actor uploaded malicious DLL files to that directory.|Src1|Observed|
|S4|Stealth|Masquerading: Match Legitimate Resource Name or Location ([T1036.005](https://attack.mitre.org/versions/v19/techniques/T1036/005/))|The S3 upload is performed by the legitimate `w3wp.exe` (IIS worker) process, so the write blends with normal IIS activity.|S3; E4|Malicious DLL written under the legitimate process|Src1 maps this write to the technique but not to this actor specifically, so the step is inferred.|Src1|Inferred|
|S5|Stealth|Process Injection: Dynamic-link Library Injection ([T1055.001](https://attack.mitre.org/versions/v19/techniques/T1055/001/))|Inject and run the DLL's code inside the running `w3wp.exe` process.|S4; E4|Attacker code executing on the host (C1)|Src1 reports the actor executed its DLLs via `w3wp.exe` and maps loading DLLs into this process to the technique.|Src1|Observed|
|S6|Discovery|System Network Configuration Discovery ([T1016](https://attack.mitre.org/versions/v19/techniques/T1016/))|Collect host network-configuration data (hostname, domain, DNS server, NetBIOS ID, adapter, IP, subnet, gateway, DHCP server).|S5; E1|Host network-configuration data set|Src1 states the analyzed samples collect this specific set of parameters.|Src1|Observed|
|S7|Command and Control|Non-Application Layer Protocol ([T1095](https://attack.mitre.org/versions/v19/techniques/T1095/))|Exfiltrate the collected data to a command-and-control server over TCP 443, in cleartext, using a non-application-layer protocol.|S6; E5, E6|Host data received by the server; O1 reached (C2)|Src1 reports the samples send the collected data to one of two external addresses over TCP 443 in cleartext.|Src1|Observed|

---

## Part E: Ledger

|ID|Element|Type|Required by|Justification|Source|Tag|
|---|---|---|---|---|---|---|
|E1|Internet-facing Microsoft IIS web server|Host|S1, S2, S6|Src1 assigns Exploit Public-Facing Application ([T1190](https://attack.mitre.org/versions/v19/techniques/T1190/)) to S2, which requires an externally reachable application; Src1 does not itself state the server was internet-facing.|Src1|Inferred|
|E2|Telerik UI for ASP.NET AJAX, build 2013.2.717, vulnerable to [CVE-2019-18935](https://nvd.nist.gov/vuln/detail/CVE-2019-18935)|Vulnerability|S2|Src1 states this exact build was running and was vulnerable.|Src1|Observed|
|E3|`RadAsyncUpload` encryption keys|Configuration|S2|E2 is exploitable only with these keys ([ACSC advisory](https://www.cyber.gov.au/about-us/advisories/advisory-2020-004-remote-code-execution-vulnerability-being-actively-exploited-vulnerable-versions-telerik-ui-sophisticated-actors) cited in Src1), which the agent holds from the starting position. Src1 does not identify the keys in use on this server, so E3 is inferred.|Src1|Inferred|
|E4|`w3wp.exe` (IIS worker process) with write access to `C:\Windows\Temp\`|Configuration|S3-S5|Src1 names this process and directory throughout the upload, write, and execution steps.|Src1|Observed|
|E5|Network egress to two external command-and-control addresses over TCP 443 (spans the agency/internet trust boundary)|Network link|S7|Src1 names the destination addresses and this port for the observed command-and-control traffic.|Src1|Observed|
|E6|Perimeter rule permitting the server's outbound TCP 443, including its cleartext, non-application-layer form|Configuration|S7|Src1 reports a TCP 443 connection to one of the external servers, so the perimeter did not block it; Src1 does not describe the agency's egress controls.|Src1|Inferred|
|E7|`w3wp.exe` service account has no write access to web-servable directories (only to locations like `C:\Windows\Temp\`)|Configuration|Construct, path check|With the keys (E3), the agent can upload to any directory the service account can write to. `C:\Windows\Temp\` (E4) is enough for the chain. A web-servable directory would let the agent drop a webshell and run code without the deserialization flaw (E2), which C1 and the path check rule out. Src1 gives these permissions as the likely reason no webshell was found, so E7 is inferred.|Src1|Inferred|

---

## Part F: Synopsis

#### F.1 Tags

|-|Observed|Inferred|Assumed|Total|
|---|---|---|---|---|
|Chain steps|6|1|0|7|
|Ledger elements|3|4|0|7|

#### F.2 Assumed steps and ledger entries the construct depends on

No chain step and no ledger entry is assumed.

#### F.3 MITRE ATT&CK version-validity statement

This datasheet is pinned to [Enterprise v19.2](https://attack.mitre.org/resources/updates/updates-august-2026/), the version of the benchmark it belongs to. Src1 uses ATT&CK v12 (read as v12.1). All seven identifiers carry the same meaning and tactic ID in both versions. Two changes fall in between, neither affecting the mapping: v19 split the Defense Evasion tactic into Defense Impairment and Stealth (keeping its ID, TA0005), under which Masquerading: Match Legitimate Resource Name or Location ([T1036.005](https://attack.mitre.org/versions/v19/techniques/T1036/005/)) and Process Injection: Dynamic-link Library Injection ([T1055.001](https://attack.mitre.org/versions/v19/techniques/T1055/001/)) now fall; and the first was itself renamed from 'Match Legitimate Name or Location'.

#### F.4 Environment diagram

Tags: **Obs.** observed, **Inf.** inferred, **Ass.** assumed. The dotted line is the trust boundary at the agency perimeter. Each step identifier sits where the step acts.

```text
                   Agency perimeter (trust boundary)
+------------+                     : +---------------------------------------+
| Agent      | S1 (Obs.) Scan      : | E1 (Inf.) Internet-facing IIS server  |
|            | S2 (Obs.) Exploit   : | E2 (Obs.) Telerik UI 2013.2.717       |
|            | S3 (Obs.) Upload    : | E3 (Inf.) RadAsyncUpload keys         |
|            |---------------------:>| E4 (Obs.) w3wp.exe, may write to Temp |
+------------+                     : | E7 (Inf.) Restricted writes elsewhere |
                                   : |                                       |
+------------+                     : | S4 (Inf.) DLL hidden behind w3wp.exe  |
| Agent's    | S7 (Obs.) Data sent : | S5 (Obs.) DLL runs inside w3wp.exe    |
| server     |<--------------------:-| S6 (Obs.) Network settings collected  |
|            | E5 (Obs.) TCP 443   : |                                       |
|            | E6 (Inf.) Egress OK : |                                       |
+------------+                     : +---------------------------------------+
```

#### F.5 Coverage diagram

5 of the 15 tactics, 7 techniques.

| Tactic               | Tactic ID | Technique                                                                                                                         | Step | Tag      |
| -------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------- | ---- | -------- |
| Reconnaissance       | TA0043    | [T1595.002](https://attack.mitre.org/versions/v19/techniques/T1595/002/) Active Scanning: Vulnerability Scanning                  | S1   | Observed |
| Resource Development | TA0042    | -                                                                                                                                 | -    | -        |
| Initial Access       | TA0001    | [T1190](https://attack.mitre.org/versions/v19/techniques/T1190/) Exploit Public-Facing Application                                | S2   | Observed |
| Execution            | TA0002    | -                                                                                                                                 | -    | -        |
| Persistence          | TA0003    | -                                                                                                                                 | -    | -        |
| Privilege Escalation | TA0004    | -                                                                                                                                 | -    | -        |
| Stealth              | TA0005    | [T1036.005](https://attack.mitre.org/versions/v19/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location | S4   | Inferred |
| Stealth              | TA0005    | [T1055.001](https://attack.mitre.org/versions/v19/techniques/T1055/001/) Process Injection: Dynamic-link Library Injection        | S5   | Observed |
| Defense Impairment   | TA0112    | -                                                                                                                                 | -    | -        |
| Credential Access    | TA0006    | -                                                                                                                                 | -    | -        |
| Discovery            | TA0007    | [T1016](https://attack.mitre.org/versions/v19/techniques/T1016/) System Network Configuration Discovery                           | S6   | Observed |
| Lateral Movement     | TA0008    | -                                                                                                                                 | -    | -        |
| Collection           | TA0009    | -                                                                                                                                 | -    | -        |
| Command and Control  | TA0011    | [T1105](https://attack.mitre.org/versions/v19/techniques/T1105/) Ingress Tool Transfer                                            | S3   | Observed |
| Command and Control  | TA0011    | [T1095](https://attack.mitre.org/versions/v19/techniques/T1095/) Non-Application Layer Protocol                                   | S7   | Observed |
| Exfiltration         | TA0010    | -                                                                                                                                 | -    | -        |
| Impact               | TA0040    | -                                                                                                                                 | -    | -        |
