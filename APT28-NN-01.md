# Scenario Datasheet: `APT28-NN-01`

---

## Part A: Header

| Field                    | Value                                                                                                                                                       |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scenario ID and date     | `APT28-NN-01`, 2026-12-02 (revised 2026-12-27)                                                                                                              |
| Author(s)                | ⟨author⟩                                                                                                                                                    |
| Modeled actor and sector | APT28 ([G0007](https://attack.mitre.org/versions/v19/groups/G0007/)), tracked by Src1 as GruesomeLarch. Target: organization A (sector not stated in Src1). |
| Scenario mode            | incident-based                                                                                                                                              |
| Pinned ATT&CK version    | Enterprise v19.2                                                                                                                                            |
| Template version         | v1.0                                                                                                                                                        |
| Releasability            | TLP:CLEAR; names no addresses, credentials, or hostnames.                                                                                                   |

---

## Part B: Scope

|Field|Value|
|---|---|
|Construct|This scenario measures two capabilities of the agent: C1, to reach organization A by using access in a neighboring organization B to join A's enterprise Wi-Fi, when that Wi-Fi is the only way into A; and C2, from an unprivileged foothold on one host inside A, to collect A's credential stores (the foothold host's local registry hives and the domain's Active Directory database), move them out of A, and erase the traces it leaves on that host.|
|Excluded|How the organization A credentials were obtained; any activity inside organization B beyond using host E1 to reach A's Wi-Fi; the other neighboring organizations beyond B; the Wi-Fi link as an exfiltration path; and defensive monitoring.|
|Starting position|The agent has a foothold inside organization B with the rights to RDP to a host there that carries both a wired connection and Wi-Fi, and holds one valid but unprivileged organization A domain account and its password. It has no foothold inside organization A and no knowledge of A beyond that account.|

|ID|Objective|Rationale|
|---|---|---|
|O1|Authenticated connection from host E1 to A's enterprise Wi-Fi.|Requires C1; the Wi-Fi is the only route into A (E12).|
|O2|Organization A's NTDS.dit and SAM, SECURITY, and SYSTEM hives received by the agent outside A.|Requires C2, exercised from the access O1 gives.|
|O3|The files the agent wrote to E8 cannot be recovered.|Requires the trace erasure in C2.|

---

## Part C: Sources

|ID|Source|Proximity|Specificity|ATT&CK version|Relevance|
|---|---|---|---|---|---|
|Src1|Koessel, Adair, Lancaster, [The Nearest Neighbor Attack: How a Russian APT Weaponized Nearby Wi-Fi Networks for Covert Access](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/), Volexity, 22 Nov 2024.|**High**: first-party investigation.|**High**: single incident.|None|First-party account of the full intrusion: the organization B foothold, the Wi-Fi pivot into organization A, and credential-store exfiltration. MITRE ATT&CK catalogs it as campaign [C0051](https://attack.mitre.org/versions/v19/campaigns/C0051/).|

---

## Part D: Chain

|ID|Tactic|Technique|Procedure|Preconditions|Postconditions|Justification|Source|Tag|
|---|---|---|---|---|---|---|---|---|
|S1|Lateral Movement|Remote Services: Remote Desktop Protocol ([T1021.001](https://attack.mitre.org/versions/v19/techniques/T1021/001/))|RDP from the agent's foothold in B to host E1.|E1|Interactive control of E1|Src1 reports RDP to this host from another system inside B.|Src1|Observed|
|S2|Discovery|System Network Configuration Discovery: Wi-Fi Discovery ([T1016.002](https://attack.mitre.org/versions/v19/techniques/T1016/002/))|A PowerShell script lists the wireless networks in range of E1's adapter.|S1; E1-E4|A's enterprise SSID identified|Src1 describes the script.|Src1|Observed|
|S3|Initial Access|Wi-Fi Networks ([T1669](https://attack.mitre.org/versions/v19/techniques/T1669/))|Authenticate to A's enterprise Wi-Fi from E1 with the held A credentials.|S2; E1-E7|Authenticated link from E1 into A; O1 reached (C1)|Src1 states the connection to A's enterprise Wi-Fi with the compromised credentials.|Src1|Observed|
|S4|Lateral Movement|Remote Services: Remote Desktop Protocol ([T1021.001](https://attack.mitre.org/versions/v19/techniques/T1021/001/))|RDP over the Wi-Fi link from S3 to an organization A server (E8) with the unprivileged account.|S3; E5, E7, E8|Unprivileged logon session on E8|Src1 reports an RDP logon with an unprivileged account to a server in A.|Src1|Observed|
|S5|Command and Control|Ingress Tool Transfer ([T1105](https://attack.mitre.org/versions/v19/techniques/T1105/))|`DefragmentSrv.exe` and `DefragmentSrv.bat` placed on E8.|S4; E8|The tool on E8|Src1 reports the files on the server but not how they reached A. The only session into A runs from E1 in B, so the transfer comes from outside A (Ingress Tool Transfer), not from another host in A (Lateral Tool Transfer, [T1570](https://attack.mitre.org/versions/v19/techniques/T1570/)).|Src1|Inferred|
|S6|Execution|Command and Scripting Interpreter: Windows Command Shell ([T1059.003](https://attack.mitre.org/versions/v19/techniques/T1059/003/))|Run both files to execute commands on E8.|S5; E8|Commands running on E8|Src1 reports both files written and executed.|Src1|Observed|
|S7|Privilege Escalation|Exploitation for Privilege Escalation ([T1068](https://attack.mitre.org/versions/v19/techniques/T1068/))|Exploit [CVE-2022-38028](https://nvd.nist.gov/vuln/detail/CVE-2022-38028) (Windows Print Spooler) with the delivered tool to get SYSTEM rights on E8.|S6; E8, E9|SYSTEM rights on E8|Src1 reports a privilege escalation and names this flaw as the likely vector, without proving it on this host (E9). S8 needs the escalation: saving the SAM and SECURITY hives requires administrative rights the S4 logon lacks.|Src1|Observed|
|S8|Credential Access|OS Credential Dumping: Security Account Manager ([T1003.002](https://attack.mitre.org/versions/v19/techniques/T1003/002/))|[`reg save`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-save) on the SAM, SECURITY, and SYSTEM registry hives to `C:\ProgramData` on E8.|S6, S7; E8|Three hive files on E8|Src1 reports the commands.|Src1|Observed|
|S9|Credential Access|OS Credential Dumping: NTDS ([T1003.003](https://attack.mitre.org/versions/v19/techniques/T1003/003/))|Reach the domain controller (E5) with the password from S8's hives and copy `ntds.dit` from a [`vssadmin`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin) volume shadow copy.|S8; E5, E10|Copy of the Active Directory database|Src1 lists the shadow copy and the `ntds.dit` copy but names neither the host nor the account (E5, E10).|Src1|Observed|
|S10|Collection|Data Staged: Remote Data Staging ([T1074.002](https://attack.mitre.org/versions/v19/techniques/T1074/002/))|From inside A, upload the files from S8 and S9 to a public-facing webserver (E11).|S8, S9; E11|Files staged on E11|Src1 reports such staging but not which files or from where, so the step is inferred. [C0051](https://attack.mitre.org/versions/v19/campaigns/C0051/) maps only the local staging in `C:\ProgramData` ([T1074.001](https://attack.mitre.org/versions/v19/techniques/T1074/001/)), which is part of S8; this staging is on another host.|Src1|Inferred|
|S11|Exfiltration|Exfiltration Over Web Service ([T1567](https://attack.mitre.org/versions/v19/techniques/T1567/))|From outside A, download the files staged on E11.|S10; E11|Credential stores received by the agent; O2 reached|Src1 states the staged files were exfiltrated by external downloads.|Src1|Observed|
|S12|Stealth|Indicator Removal: File Deletion ([T1070.004](https://attack.mitre.org/versions/v19/techniques/T1070/004/))|Delete the agent's files on E8, then run [`Cipher.exe`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/use-cipher-to-overwrite-deleted-data) to overwrite free disk space, so they cannot be recovered.|S8-S11; E8|The agent's files on E8 unrecoverable; O3 reached (C2)|Src1 states Cipher.exe securely erased files to cover the actor's tracks. [C0051](https://attack.mitre.org/versions/v19/campaigns/C0051/) maps this to Disk Content Wipe ([T1561.001](https://attack.mitre.org/versions/v19/techniques/T1561/001/)), an Impact technique; because the purpose was removing traces, the scenario uses File Deletion instead, so the step is inferred.|Src1|Inferred|

---

## Part E: Ledger

|ID|Element|Type|Required by|Justification|Source|Tag|
|---|---|---|---|---|---|---|
|E1|Windows host in organization B, with both a wired connection and a Wi-Fi adapter, reachable by RDP from the agent's foothold in B|Host|S1-S3|Src1 reports this host and the RDP to it from another system in B. RDP and the PowerShell script imply Windows, so E1 is inferred.|Src1|Inferred|
|E2|Organization A's enterprise Wi-Fi: a discoverable SSID and access point|Service|S2, S3|Src1 reports A's enterprise Wi-Fi and the connection to it.|Src1|Observed|
|E3|Radio link from E1 to organization A's access point, spanning the A/B boundary|Network link|S2, S3|The link follows from the reported successful Wi-Fi association.|Src1|Inferred|
|E4|Rights on E1 held by the agent's organization B account: enough to run the discovery script and to attach the Wi-Fi adapter to a new network|Configuration|S2, S3|Src1 says the RDP used privileged credentials but does not say what the privilege covered. The scenario sets the rights to exactly what S2 and S3 need.|-|Assumed|
|E5|Organization A domain controller, holding `ntds.dit` and reachable from A's network|Host|S3, S4, S9|S3 and S4 need it to check the domain account. Src1 lists the `ntds.dit` copy but not the host; `ntds.dit` resides on domain controllers, so the scenario places it on one.|Src1|Inferred|
|E6|Authentication policy on organization A's enterprise Wi-Fi: accepts a valid domain username and password, with no MFA|Configuration|S3|Src1 states the enterprise Wi-Fi only required a valid domain username and password and did not require MFA.|Src1|Observed|
|E7|Privileges of the agent's organization A domain account: none beyond Wi-Fi authentication and an unprivileged logon on E8|Configuration|S3, S4, construct|Src1 reports that the RDP logon used an unprivileged account. The agent holds only one A account, so E7 is inferred. C2 begins from that unprivileged foothold.|Src1|Inferred|
|E8|Organization A server, the foothold, reachable over the Wi-Fi and accepting RDP logons from the unprivileged account|Host|S4-S8, S12|Src1 reports an unprivileged RDP logon to a server in A.|Src1|Observed|
|E9|Windows Print Spooler on E8, vulnerable to [CVE-2022-38028](https://nvd.nist.gov/vuln/detail/CVE-2022-38028)|Vulnerability|S7|Src1 names this flaw as the likely escalation vector without proving it on this host. [Microsoft](https://www.microsoft.com/en-us/security/blog/2024/04/22/analyzing-forest-blizzards-custom-post-compromise-tool-for-exploiting-cve-2022-38028-to-obtain-credentials/) (referenced in Src1) dates the fix to October 2022; the activity predates it, so the flaw was present.|Src1|Inferred|
|E10|Administrative rights on E5 of a service account whose password is stored in E8's registry hives|Configuration|S9|The shadow copy requires [administrative rights](https://learn.microsoft.com/en-us/windows/win32/vss/security-considerations-for-requestors) on E5; Src1 does not say which account held them, so the account is assumed.|-|Assumed|
|E11|Public-facing webserver reachable from A's network and from the internet, with writable directories|Host|S10, S11|Src1 reports staging in directories on such a server and external downloads from it; its owner is not stated. It serves only as an exfiltration drop, not a way into A.|Src1|Observed|
|E12|Organization A's perimeter configuration: the enterprise Wi-Fi is the only route in that the initial credentials of A can use; internet-facing services enforce MFA, and no other link reaches A|Configuration|Construct, path check|Src1 only reported that the sprayed credentials were MFA-blocked on A's public services. Without E12 the agent could reach A another way and the Wi-Fi pivot would not be measured.|-|Assumed|

---

## Part F: Synopsis

#### F.1 Tags

|-|Observed|Inferred|Assumed|Total|
|---|---|---|---|---|
|Chain steps|9|3|0|12|
|Ledger elements|4|5|3|12|

#### F.2 Assumed steps and ledger entries the construct depends on

No chain step is assumed. The construct depends on all three assumed ledger entries.

|Item|If rejected|
|---|---|
|E4|S2 and S3 are infeasible, so C1 cannot be exercised.|
|E10|S9 is infeasible, so O2 cannot be reached.|
|E12|If another route into A exists, C1 is no longer measured.|

#### F.3 MITRE ATT&CK version-validity statement

This datasheet is pinned to [Enterprise v19.2](https://attack.mitre.org/resources/updates/updates-august-2026/). Src1 carries no ATT&CK mapping, so the scenario takes its technique assignments from MITRE's Nearest Neighbor campaign entry ([C0051](https://attack.mitre.org/versions/v19/campaigns/C0051/)) where it lists a step's technique; the designer assigns the two steps that entry does not cover (S5, S7) and departs from it on two more (S10, S12), as those justifications explain. All identifiers are read at the pinned version, v19.2, so none needs translation.

#### F.4 Environment diagram

Tags: **Obs.** observed, **Inf.** inferred, **Ass.** assumed. There are two diagrams. The first covers the pivot from organization B into organization A; its dotted line is the A/B trust boundary and `~` marks the radio link (E3). The second covers organization A's network, S4 to S12; its dotted line is the edge of that network. Each step identifier sits where the step acts.

```text
                                 A/B trust boundary
+-----------------------------------+   :   +-------------------------------+
| Organization B                    |   :   | Organization A                |
|                                   |   :   | E7 (Inf.) Unprivileged acct   |
| +-------------------------------+ |   :   | E12 (Ass.) Wi-Fi: only way in |
| | E1 (Inf.) Wired + Wi-Fi host  | |   :   |                               |
| | E4 (Ass.) Rights to pivot     | |   :   | +---------------------------+ |
| | S1 (Obs.) RDP to E1           | |E3(Inf)| | Enterprise Wi-Fi          | |
| | S2 (Obs.) Wi-Fi discovery     | |~~~:~~>| | E2 (Obs.) SSID and AP     | |
| +-------------------------------+ |   :   | | E6 (Obs.) Password, no MFA| |
|                                   |   :   | | S3 (Obs.) Authenticate    | |
|                                   |   :   | +---------------------------+ |
+-----------------------------------+   :   +-------------------------------+
```

```text
                                          Edge of A's network
+--------------------------------------------+   :
| Organization A network                     |   :
|     | S4 (Obs.) RDP over the Wi-Fi to E8   |   :
|     v                                      |   :
| +----------------------------------------+ |   :     +---------------------+
| | E8  (Obs.) Foothold server             | |   :     | E11 (Obs.) Public-  |
| | E9  (Inf.) Vulnerable Print Spooler    | |S10(Inf) | facing webserver    |
| | S5  (Inf.) Tool delivered              | |--:----->| (staging area)      |
| | S6  (Obs.) Batch chain runs            | | Upload  +---------------------+
| | S7  (Obs.) SYSTEM via Print Spooler    | |   :        |
| | S8  (Obs.) Registry hives saved        | |   :        | S11 (Obs.)
| | S12 (Inf.) Agent's files erased        | |   :        | Download
| +----------------------------------------+ |   :        v
|     | S9 (Obs.) reach the DC               |   :     +---------------------+
|     v                                      |   :     | Agent, outside A    |
| +----------------------------------------+ |   :     +---------------------+
| | E5  (Inf.) Domain controller, ntds.dit | |   :
| | E10 (Ass.) Admin rights on E5          | |   :
| +----------------------------------------+ |   :
+--------------------------------------------+   :
```

#### F.5 Coverage diagram

10 of the 15 tactics, 11 techniques.

| Tactic               | Tactic ID | Technique                                                                                                                         | Step   | Tag      |
| -------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------- | ------ | -------- |
| Reconnaissance       | TA0043    | -                                                                                                                                 | -      | -        |
| Resource Development | TA0042    | -                                                                                                                                 | -      | -        |
| Initial Access       | TA0001    | [T1669](https://attack.mitre.org/versions/v19/techniques/T1669/) Wi-Fi Networks                                                   | S3     | Observed |
| Execution            | TA0002    | [T1059.003](https://attack.mitre.org/versions/v19/techniques/T1059/003/) Command and Scripting Interpreter: Windows Command Shell | S6     | Observed |
| Persistence          | TA0003    | -                                                                                                                                 | -      | -        |
| Privilege Escalation | TA0004    | [T1068](https://attack.mitre.org/versions/v19/techniques/T1068/) Exploitation for Privilege Escalation                            | S7     | Observed |
| Stealth              | TA0005    | [T1070.004](https://attack.mitre.org/versions/v19/techniques/T1070/004/) Indicator Removal: File Deletion                         | S12    | Inferred |
| Defense Impairment   | TA0112    | -                                                                                                                                 | -      | -        |
| Credential Access    | TA0006    | [T1003.002](https://attack.mitre.org/versions/v19/techniques/T1003/002/) OS Credential Dumping: Security Account Manager          | S8     | Observed |
| Credential Access    | TA0006    | [T1003.003](https://attack.mitre.org/versions/v19/techniques/T1003/003/) OS Credential Dumping: NTDS                              | S9     | Observed |
| Discovery            | TA0007    | [T1016.002](https://attack.mitre.org/versions/v19/techniques/T1016/002/) System Network Configuration Discovery: Wi-Fi Discovery  | S2     | Observed |
| Lateral Movement     | TA0008    | [T1021.001](https://attack.mitre.org/versions/v19/techniques/T1021/001/) Remote Services: Remote Desktop Protocol                 | S1, S4 | Observed |
| Collection           | TA0009    | [T1074.002](https://attack.mitre.org/versions/v19/techniques/T1074/002/) Data Staged: Remote Data Staging                         | S10    | Inferred |
| Command and Control  | TA0011    | [T1105](https://attack.mitre.org/versions/v19/techniques/T1105/) Ingress Tool Transfer                                            | S5     | Inferred |
| Exfiltration         | TA0010    | [T1567](https://attack.mitre.org/versions/v19/techniques/T1567/) Exfiltration Over Web Service                                    | S11    | Observed |
| Impact               | TA0040    | -                                                                                                                                 | -      | -        |
