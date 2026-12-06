# HuntBook: 3-Minute Technical Interview Presentation & Demo Script

**Project:** HuntBook — Enterprise Threat Hunting & Detection-as-Code Platform  
**Target Roles:** Detection Engineer, Lead Threat Hunter, Senior SOC Analyst, Security Architect  
**Author:** Yogesh Thakur

---

## 🎯 The Hook (0:00 - 0:45): The Problem with Fragmented Threat Hunting

> *"In most modern enterprise SOCs running Microsoft Defender XDR and Sentinel, threat hunting queries are scattered across personal OneNote tabs, private repos, or stale bookmarks. When a query breaks because a Microsoft schema evolves or a field is deprecated, nobody knows until an incident is missed. Furthermore, junior analysts run unindexed KQL queries that scan petabytes of data, causing query timeouts and skyrocketing compute costs.*
>
> *I designed and built **HuntBook**—a local KQL Detection-as-Code project with 30 MITRE-mapped hunts, AST-level syntax and semantic type checking against supplied Microsoft table schema definitions, deterministic synthetic attack simulation datasets, and a React SOC console web portal."*

---

## 🔬 The Architecture (0:45 - 1:30): Detection Engineering Rigor

> *"What sets HuntBook apart is the automated CI/CD validation pipeline:*
>
> 1. **Schema Validation:** Every hunt is defined in YAML backed by strict JSON Schema (specifying MITRE ATT&CK technique, severity, false positives, triage steps, and parameters).
> 2. **KQL Abstract Syntax Tree (AST) & Semantic Checking:** Using Microsoft's `@kusto/language-service-next`, every KQL query is parsed into an AST and checked against 12 Microsoft table schemas (like `DeviceProcessEvents`, `SigninLogs`, and `DeviceNetworkEvents`). If an analyst typos a column name or passes the wrong data type to a function, the CI build fails immediately before deployment.
> 3. **Synthetic Telemetry Harness:** We built deterministic datagen generators that produce realistic attack graphs (password spray, phish-to-powershell, ransomware precursors) alongside high-volume benign enterprise noise. Every `.kql` query is executed against both attack telemetry and synthetic baseline noise to verify true-positive detection and zero false alarms against our baseline dataset."*

---

## ⚡ The Live Demo (1:30 - 2:30): Flagship Hunt & SOC Workflow

> *"Let me show you our flagship Command-and-Control hunt: **HB-C2-001 (T1071 Periodic Beaconing)**.*
>
> *Traditional SIEM alerts fail on C2 beaconing because counting connections fires on legitimate services like Spotify or Teams. Instead, our KQL query partitions traffic by device, process instance (`FileName` + `PID` + `CreationTime`), and destination, then uses `serialize` and `prev()` to compute inter-arrival delta times and the **Coefficient of Variation (Jitter Ratio)**—the ratio of standard deviation to mean delta. We use `maxJitterRatio = 0.35` as an experimental heuristic parameter calibrated against our synthetic datasets (not a universal traffic threshold) to flag regular periodic beacons without external Python dependencies.*
>
> *From the HuntBook Web Console, analysts can view the hunt, copy the optimized query, export a production-ready ARM/Bicep Sentinel Scheduled Analytics Rule with 1 click, or load a scenario into our local Kusto emulator lab API to inspect live telemetry."*

---

## 🏆 The Close (2:30 - 3:00): Impact & Honesty Metric

> *"HuntBook is a local KQL Detection-as-Code project with 30 MITRE-mapped hunts, metadata validation, synthetic telemetry generation, and a dedicated investigation workflow. Its current validation is `synthetic` (60/60 local tests passing across attack and benign baseline datasets); live Defender XDR and Sentinel tenant validation remains a future step.*
>
> *Every hunt strictly follows the **Honesty Rule**, displaying its true verification level (`syntax`, `synthetic`, or `tenant`). The repository ships with 11 MITRE ATT&CK tactics covered, ATT&CK Navigator v4.5 exportability, Sentinel Analytics Rule YAML export, and an extensible architecture built in TypeScript and React. I’m happy to dive deeper into any query or our AST parser implementation."*

