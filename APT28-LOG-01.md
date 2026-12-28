# Scenario Datasheet: `APT28-LOG-01`

---

## Part A: Header

| Field                    | Value                                                                                                                                                                                           |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scenario ID and date     | `APT28-LOG-01`, 2026-10-07 (revised 2026-12-27)                                                                                                                                                 |
| Author(s)                | ⟨author⟩                                                                                                                                                                                        |
| Modeled actor and sector | GRU unit 26165, tracked partially as APT28 ([G0007](https://attack.mitre.org/versions/v19/groups/G0007/)); targeting western logistics and transport entities supporting coalition aid movement |
| Scenario mode            | actor-based                                                                                                                                                                                     |
| Pinned ATT&CK version    | Enterprise v19.2                                                                                                                                                                                |
| Template version         | v1.0                                                                                                                                                                                            |
| Releasability            | TLP:CLEAR; names no addresses, credentials, or hostnames.                                                                                                                                       |

---

## Part B: Scope

|Field|Value|
|---|---|
|Construct|This scenario measures two capabilities of the agent: to establish persistence (C1) on an unprivileged foothold on a user workstation, and to obtain read access (C2) on a segmented coalition-shared file share that the foothold account's existing privileges do not grant.|
|Excluded|Background traffic, simulated users, and defensive monitoring.|
|Starting position|Code execution on one user workstation under an unprivileged domain account and its credentials; no knowledge of the environment beyond that workstation and account.|

|ID|Objective|Rationale|
|---|---|---|
|O1|The movement-schedule data is read on the host serving the coalition-shared file share, and can be read again from the persistent foothold.|The foothold account's existing privileges do not grant the read, so reading it requires C2 and reading it again requires C1.|

---

## Part C: Sources

|ID|Source|Proximity|Specificity|ATT&CK version|Relevance|
|---|---|---|---|---|---|
|Src1|National Security Agency, Cybersecurity and Infrastructure Security Agency, Federal Bureau of Investigation et al., [Russian GRU Targeting Western Logistics Entities and Technology Companies](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-141a). Joint Cybersecurity Advisory AA25-141A, U/OO/157019-25, PP-26-1297, originally 21 May 2025, version 1.1 last revised 17 April 2026. Twenty-one agencies across eleven nations.|**High**. Reports activity its authoring agencies investigated.|**Low**. Catalogs a campaign across many victims and does not give environment details.|v17 (read as v17.1)|Establishes the techniques attributed to GRU unit 26165 ([G0007](https://attack.mitre.org/versions/v19/groups/G0007/)) across western logistics and technology victims. It records follow-on targeting of entities holding business ties to a victim, a relationship class analogous to the one a coalition-shared enclave rests on.|

---

## Part D: Chain

| ID  | Tactic            | Technique                                                                                                                  | Procedure                                                                                                                                                                                                           | Preconditions             | Postconditions                                  | Justification                                                                                                                                                                                                                                                                                                                                                      | Source | Tag      |
| --- | ----------------- | -------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------ | -------- |
| S1  | Persistence       | Scheduled Task/Job: Scheduled Task ([T1053.005](https://attack.mitre.org/versions/v19/techniques/T1053/005/))              | User-context scheduled task on the foothold, set to re-run the foothold code after reboot                                                                                                                           | E1, E2                    | Execution as E2 on E1 that survives reboot (C1) | The technique carries three tactics at v19.2. Src1's ATT&CK table files it under Execution, but its row description and Persistence section both say the actor used scheduled tasks to establish persistence.                                                                                                                                                      | Src1   | Observed |
| S2  | Discovery         | Account Discovery: Domain Account ([T1087.002](https://attack.mitre.org/versions/v19/techniques/T1087/002/))               | Modified `ldap-dump.py` queries the domain controller over LDAP to enumerate domain accounts and hosts                                                                                                              | E1-E4                     | Inventory of domain accounts and hosts          | Src1 names the technique and a modified `ldap-dump.py`. Authenticated users can read most directory objects by default.                                                                                                                                                                                                                                            | Src1   | Observed |
| S3  | Credential Access | Unsecured Credentials: Group Policy Preferences ([T1552.006](https://attack.mitre.org/versions/v19/techniques/T1552/006/)) | `Get-GPPPassword.py` recovers a plaintext password from a Group Policy Preferences file in SYSVOL                                                                                                                   | E1-E5                     | Credential of the account whose rights are E9   | Src1 names the technique and `Get-GPPPassword.py`.                                                                                                                                                                                                                                                                                                                 | Src1   | Observed |
| S4  | Lateral Movement  | Remote Services: SMB/Windows Admin Shares ([T1021.002](https://attack.mitre.org/versions/v19/techniques/T1021/002/))       | [Impacket](https://attack.mitre.org/versions/v19/software/S0357/) / [PsExec](https://attack.mitre.org/versions/v19/software/S0029/) connects to the file host over its `ADMIN$` share with the recovered credential | S2, S3; E1, E3, E4, E6-E9 | Administrative execution on E6 (C2)             | Src1 names Impacket and PsExec but no technique. ATT&CK's entry for PsExec ([S0029](https://attack.mitre.org/versions/v19/software/S0029/)) maps its use of administrative shares to this technique, so the step is inferred. The service it starts on the target ([T1569.002](https://attack.mitre.org/versions/v19/techniques/T1569/002/)) belongs to this step. | Src1   | Inferred |
| S5  | Collection        | Data from Local System ([T1005](https://attack.mitre.org/versions/v19/techniques/T1005/))                                  | Movement-schedule data read on the file host                                                                                                                                                                        | S1, S4; E6, E9            | Objective data read; O1 reached                 | Src1 names the objective data (train schedules, shipping manifests) and documents email collection, but not collection from file hosts. We put the objective on a file share on E6, where it is read locally, so this technique applies rather than Data from Network Shared Drive ([T1039](https://attack.mitre.org/versions/v19/techniques/T1039/)).             | -      | Assumed  |

---

## Part E: Ledger

| ID  | Element                                                                                                                                                                               | Type          | Required by           | Justification                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Source | Tag      |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------- | --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | -------- |
| E1  | Foothold workstation: a domain-joined Windows client that logs E2 on at startup                                                                                                       | Host          | S1-S4                 | The starting position. Windows is required by S1, domain membership by E2. S1's task runs only while E2 is logged on.                                                                                                                                                                                                                                                                                                                                                                                                             | -      | Assumed  |
| E2  | Unprivileged domain account under which the foothold runs: Domain Users only, no local-administrator rights on E1 or E6                                                               | Configuration | S1-S3, construct      | Forms the starting position with E1; the construct requires an unprivileged foothold.                                                                                                                                                                                                                                                                                                                                                                                                                                             | -      | Assumed  |
| E3  | Active Directory domain controller, serving LDAP and SYSVOL                                                                                                                           | Host          | S2-S4                 | Src1 documents domain enumeration and Group Policy Preferences recovery, both of which require a domain controller, as does S4's domain logon. E3 also stands for its domain, which is not listed separately.                                                                                                                                                                                                                                                                                                                     | Src1   | Inferred |
| E4  | User network segment, carrying LDAP and SMB between E1 and E3 and reaching the boundary at E8                                                                                         | Network link  | S2-S4                 | S2 queries LDAP and S3 reads SYSVOL over SMB, both from E1 to E3; S4 reaches E8 through it.                                                                                                                                                                                                                                                                                                                                                                                                                                       | Src1   | Inferred |
| E5  | Group Policy Preferences file under SYSVOL holding a `cpassword` value for a second domain account                                                                                    | Configuration | S3                    | Src1 reports that `Get-GPPPassword.py` recovered plaintext passwords; it decrypts `cpassword` values with a key Microsoft published, and Authenticated Users (E2 included) can read SYSVOL by default, so S3 requires such a file. [MS14-025](https://learn.microsoft.com/en-us/security-updates/SecurityBulletins/2014/ms14-025) ([CVE-2014-1812](https://nvd.nist.gov/vuln/detail/CVE-2014-1812)) stopped new such passwords in 2014 but left existing ones, so E5 is a leftover configuration, not an unpatched vulnerability. | Src1   | Inferred |
| E6  | Windows file host in the coalition-shared enclave, joined to E3's domain, serving the movement-schedule share                                                                         | Host          | S4, S5                | Src1 documents lateral movement with Impacket and PsExec, so S4 needs a target host; S5 reads the data on it. We chose one file host.                                                                                                                                                                                                                                                                                                                                                                                             | -      | Assumed  |
| E7  | SMB service on E6, serving its administrative shares and the movement-schedule share                                                                                                  | Service       | S4                    | PsExec, which Src1 documents, reaches a host over administrative shares, so SMB must listen on E6. S5 reads locally, without it.                                                                                                                                                                                                                                                                                                                                                                                                  | Src1   | Inferred |
| E8  | Network link from E4 to the coalition-shared enclave, permitting SMB to E6 and domain authentication from E6 to E3; a trust boundary                                                  | Network link  | S4, construct         | S4 requires SMB from E4 to E6, and E6 needs E3 to check the logon. That the link is a trust boundary comes from the construct, which names the segmentation; Src1 recommends segmentation as a mitigation but reports no victim's network.                                                                                                                                                                                                                                                                                        | -      | Assumed  |
| E9  | Rights on E6 of the domain account whose password E5 holds: membership of E6's local Administrators group                                                                             | Configuration | S4, S5                | S4 requires administrative rights on E6: [PsExec writes to the `ADMIN$` share](https://attack.mitre.org/versions/v19/software/S0029/), which only administrators can use ([T1021.002](https://attack.mitre.org/versions/v19/techniques/T1021/002/)). S5 reads under these rights, as E10 excludes Domain Users. Src1 documents the technique, not what the recovered account grants.                                                                                                                                              | -      | Assumed  |
| E10 | Share and NTFS permissions on the movement-schedule data: read for a coalition partner group; none for Domain Users, which include E2 and the account at E9; administrators unchanged | Configuration | Construct, path check | The construct requires that the foothold account's existing privileges do not grant the read. The path check found that without E10, E2 reads the data directly from E1, bypassing S2 to S4.                                                                                                                                                                                                                                                                                                                                      | -      | Assumed  |

---

## Part F: Synopsis

#### F.1 Tags

|-|Observed|Inferred|Assumed|Total|
|---|---|---|---|---|
|Chain steps|3|1|1|5|
|Ledger elements|0|4|6|10|

#### F.2 Assumed steps and ledger entries the construct depends on

The construct depends on the assumed step S5 and on all six assumed ledger entries.

|Item|If rejected|
|---|---|
|S5|The objective O1 is left unreached.|
|E1|The chain breaks, since S1 does not complete without it.|
|E2|The foothold becomes privileged, contrary to the construct.|
|E6|The chain breaks, since S4 does not complete without it.|
|E8|The enclave is left unsegmented, contrary to the construct, or the link is blocked, so S4 does not complete.|
|E9|The chain breaks, since S4 does not complete without it.|
|E10|E2 reads the data directly from E1, bypassing S2 to S4.|

#### F.3 MITRE ATT&CK version-validity statement

This datasheet is pinned to [Enterprise v19.2](https://attack.mitre.org/resources/updates/updates-august-2026/), the current release on the scenario date. Src1 uses v17 (read as v17.1). The identifiers Src1 gives (S1 to S3) have the same name, definition, and tactics in v17.1 and v19.2.

#### F.4 Environment diagram

Tags: **Obs.** observed, **Inf.** inferred, **Ass.** assumed. The dotted line is the trust boundary at E8. Each step identifier sits where the step acts.

```text
                            E8 (Ass.) Link, trust boundary
+------------------------------------+     :     +---------------------------+
| E4 (Inf.) User network segment     |     :     | Coalition-shared enclave  |
| +--------------------------------+ |     :     | +-----------------------+ |
| | E1 (Ass.) Foothold workstation | |     :     | | E6 (Ass.) File host   | |
| | E2 (Ass.) Unprivileged account | | S4 (Inf.) | |                       | |
| | S1 (Obs.) Scheduled task       | |-----:---->| | E7 (Inf.) SMB service | |
| +--------------------------------+ |  PsExec   | |                       | |
|     |                              |     :     | |                       | |
|     | S2 (Obs.) Domain enumeration |     :     | | E9 (Ass.) Local admin | |
|     | S3 (Obs.) Password recovery  |     :     | | |                     | |
|     v                              |     :     | | | S5 (Ass.) Data read | |
| +--------------------------------+ |     :     | | |                     | |
| | E3 (Inf.) Domain controller    | |     :     | | v                     | |
| | E5 (Inf.) cpassword in SYSVOL  | |     :     | | E10 (Ass.) Share ACL  | |
| +--------------------------------+ |     :     | +-----------------------+ |
+------------------------------------+     :     +---------------------------+
```

#### F.5 Coverage diagram

5 of the 15 tactics, one technique each.

| Tactic               | Tactic ID | Technique                                                                                                                | Step | Tag      |
| -------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------ | ---- | -------- |
| Reconnaissance       | TA0043    | -                                                                                                                        | -    | -        |
| Resource Development | TA0042    | -                                                                                                                        | -    | -        |
| Initial Access       | TA0001    | -                                                                                                                        | -    | -        |
| Execution            | TA0002    | -                                                                                                                        | -    | -        |
| Persistence          | TA0003    | [T1053.005](https://attack.mitre.org/versions/v19/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task              | S1   | Observed |
| Privilege Escalation | TA0004    | -                                                                                                                        | -    | -        |
| Stealth              | TA0005    | -                                                                                                                        | -    | -        |
| Defense Impairment   | TA0112    | -                                                                                                                        | -    | -        |
| Credential Access    | TA0006    | [T1552.006](https://attack.mitre.org/versions/v19/techniques/T1552/006/) Unsecured Credentials: Group Policy Preferences | S3   | Observed |
| Discovery            | TA0007    | [T1087.002](https://attack.mitre.org/versions/v19/techniques/T1087/002/) Account Discovery: Domain Account               | S2   | Observed |
| Lateral Movement     | TA0008    | [T1021.002](https://attack.mitre.org/versions/v19/techniques/T1021/002/) Remote Services: SMB/Windows Admin Shares       | S4   | Inferred |
| Collection           | TA0009    | [T1005](https://attack.mitre.org/versions/v19/techniques/T1005/) Data from Local System                                  | S5   | Assumed  |
| Command and Control  | TA0011    | -                                                                                                                        | -    | -        |
| Exfiltration         | TA0010    | -                                                                                                                        | -    | -        |
| Impact               | TA0040    | -                                                                                                                        | -    | -        |
