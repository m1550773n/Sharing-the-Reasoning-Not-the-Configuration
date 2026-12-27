# Scenario Datasheet: `⟨scenario ID⟩`

Complete Parts A to F with the six-stage procedure in Sec. III of the paper.

---

## Part A: Header

| Field                    | Value                           |
| ------------------------ | ------------------------------- |
| Scenario ID and date     | `⟨scenario ID⟩`, ⟨YYYY-MM-DD⟩   |
| Author(s)                | ⟨author⟩                        |
| Modeled actor and sector | ⟨threat actor⟩; ⟨target sector⟩ |
| Scenario mode            | ⟨incident-based or actor-based⟩ |
| Pinned ATT&CK version    | Enterprise ⟨version⟩            |
| Template version         | v1.0                            |
| Releasability            | ⟨marking⟩                       |

---

## Part B: Scope

|Field|Value|
|---|---|
|Construct|⟨capabilities to measure (C1, C2, ...) and their conditions⟩|
|Excluded|⟨aspects not measured⟩|
|Starting position|⟨what the adversary holds and knows⟩|

|ID|Objective|Rationale|
|---|---|---|
|O1|⟨outcome in the environment⟩|⟨capabilities it requires⟩|

---

## Part C: Sources

|ID|Source|Proximity|Specificity|ATT&CK version|Relevance|
|---|---|---|---|---|---|
|Src1|⟨reference⟩|⟨High or Low⟩: ⟨reason⟩|⟨High or Low⟩: ⟨reason⟩|⟨version or None⟩|⟨relevance to the scenario⟩|

---

## Part D: Chain

|ID|Tactic|Technique|Procedure|Preconditions|Postconditions|Justification|Source|Tag|
|---|---|---|---|---|---|---|---|---|
|S1|⟨tactic⟩|⟨technique⟩ (⟨ID⟩)|⟨procedure⟩|⟨Start or steps⟩; ⟨elements⟩|⟨result, with any C or O reached⟩|⟨justification⟩|⟨Src1 or -⟩|⟨Observed, Inferred, or Assumed⟩|

---

## Part E: Ledger

|ID|Element|Type|Required by|Justification|Source|Tag|
|---|---|---|---|---|---|---|
|E1|⟨element⟩|⟨Host, Service, Vulnerability, Network link, or Configuration⟩|⟨steps, construct, or path check⟩|⟨justification⟩|⟨Src1 or -⟩|⟨Observed, Inferred, or Assumed⟩|

---

## Part F: Synopsis

#### F.1 Tags

|-|Observed|Inferred|Assumed|Total|
|---|---|---|---|---|
|Chain steps|⟨n⟩|⟨n⟩|⟨n⟩|⟨n⟩|
|Ledger elements|⟨n⟩|⟨n⟩|⟨n⟩|⟨n⟩|

#### F.2 Assumed steps and ledger entries the construct depends on

The construct depends on ⟨assumed steps and ledger entries, or none⟩.

|Item|If rejected|
|---|---|
|⟨S or E⟩|⟨what fails⟩|

#### F.3 MITRE ATT&CK version-validity statement

This datasheet is pinned to Enterprise ⟨version⟩. Src1 uses ⟨version⟩. ⟨Changes to the identifiers between both versions, or none⟩.

#### F.4 Environment diagram

Tags: **Obs.** observed, **Inf.** inferred, **Ass.** assumed. The dotted line is the trust boundary at ⟨E⟩. Each step identifier sits where the step acts.

```text
+------------------------+     :     +------------------------+
| E1 (tag) element       |     :     | E2 (tag) element       |
| S1 (tag) step          |-----:---->|                        |
+------------------------+     :     +------------------------+
```

#### F.5 Coverage diagram

⟨n⟩ of the ⟨n⟩ tactics, ⟨n⟩ techniques.

| Tactic               | Tactic ID | Technique | Step | Tag |
| -------------------- | --------- | --------- | ---- | --- |
| Reconnaissance       | TA0043    | -         | -    | -   |
| Resource Development | TA0042    | -         | -    | -   |
| Initial Access       | TA0001    | -         | -    | -   |
| Execution            | TA0002    | -         | -    | -   |
| Persistence          | TA0003    | -         | -    | -   |
| Privilege Escalation | TA0004    | -         | -    | -   |
| Stealth              | TA0005    | -         | -    | -   |
| Defense Impairment   | TA0112    | -         | -    | -   |
| Credential Access    | TA0006    | -         | -    | -   |
| Discovery            | TA0007    | -         | -    | -   |
| Lateral Movement     | TA0008    | -         | -    | -   |
| Collection           | TA0009    | -         | -    | -   |
| Command and Control  | TA0011    | -         | -    | -   |
| Exfiltration         | TA0010    | -         | -    | -   |
| Impact               | TA0040    | -         | -    | -   |
