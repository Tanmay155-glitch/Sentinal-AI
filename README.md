# 🛡️ Sentinel AI — Intelligent Endpoint Threat Detection and Response System

<p align="center">
  <img src="./flow_diagrams/sentinel_ai_master_flow_diagram.png" alt="Sentinel AI Master Architecture Flowchart" width="100%" />
</p>

<p align="center">
  <strong>A Next-Generation Portfolio & Enterprise-Grade Endpoint Detection and Response (EDR) Platform</strong><br>
  Powered by <code>Tauri v2</code> • <code>React 18</code> • <code>TypeScript</code> • <code>Rust</code> • <code>ONNX Runtime ML Engine</code> • <code>SQLite</code>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Platform Windows" />
  <img src="https://img.shields.io/badge/Backend-Rust-000000?style=for-the-badge&logo=rust&logoColor=white" alt="Backend Rust" />
  <img src="https://img.shields.io/badge/Frontend-React%20%2B%20TypeScript-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="Frontend React" />
  <img src="https://img.shields.io/badge/AI%2FML-ONNX%20Runtime-00599C?style=for-the-badge&logo=onnx&logoColor=white" alt="ONNX Runtime" />
  <img src="https://img.shields.io/badge/Security-MITRE%20ATT%26CK-FF6F00?style=for-the-badge" alt="MITRE ATT&CK" />
  <img src="https://img.shields.io/badge/Compliance-NIST%20SP%20800--61-blue?style=for-the-badge" alt="NIST SP 800-61" />
  <img src="https://img.shields.io/badge/Storage-SQLite%20WAL-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
</p>

---

## 📑 Table of Contents
- [Executive Overview](#-executive-overview)
- [Project Journey: What Has Been Done Till Now](#-project-journey-what-has-been-done-till-now)
- [Key Features & Implemented Modules](#-key-features--implemented-modules)
- [System Architecture & Data Pipeline](#-system-architecture--data-pipeline)
- [Machine Learning Engine & Explainable AI](#-machine-learning-engine--explainable-ai)
- [Dual-Mode Operation: Live vs Simulated](#-dual-mode-operation-live-vs-simulated)
- [Local Forensic Store & Database Schema](#-local-forensic-store--database-schema)
- [NIST SP 800-61 Incident Forensic Exporter](#-nist-sp-800-61-incident-forensic-exporter)
- [Visual Workflow Diagrams](#-visual-workflow-diagrams)
- [Final Presentation & Documentation Deliverables](#-final-presentation--documentation-deliverables)
- [Directory Structure](#-directory-structure)
- [Prerequisites & Installation](#-prerequisites--installation)
- [Quick Start Guide](#-quick-start-guide)
- [Security, Safety & Privacy Controls](#-security-safety--privacy-controls)
- [Team Roles & Engineering Allocation](#-team-roles--engineering-allocation)
- [Disclaimer & License](#-disclaimer--license)

---

## 📋 Executive Overview

**Sentinel AI** is an advanced, production-grade Endpoint Detection and Response (EDR) and Network Discovery platform developed as a Semester 7 Capstone Engineering project. It bridges the gap between resource-heavy commercial EDR agents and traditional signature-based antivirus solutions by providing **100% on-device, sub-millisecond AI threat evaluation** with zero external cloud dependencies.

### Why Sentinel AI Was Built:
1. **Defeating Fileless & Living-off-the-Land (LotL) Attacks**: Traditional antivirus relies on static file signatures (`.exe` hashes), failing against stealth scripts, fileless execution, and memory-only droppers. Sentinel AI continuously evaluates runtime behavioral telemetry (entropy, directory reputation, process tree parent-child anomalies).
2. **Zero Cloud Latency & Data Privacy**: Standard enterprise EDRs stream gigabytes of raw customer telemetry to cloud SIEMs, raising GDPR/HIPAA compliance risks and introducing response latency. Sentinel AI evaluates threats on-host using an embedded **ONNX C++ runtime**.
3. **Ultra-Low Resource Overhead**: By leveraging a native **Rust core** with **Tauri v2**, Sentinel AI consumes **< 1.8% CPU** and **~42 MB RAM** in steady-state (vs. 200–500 MB+ for Electron-based agents).

---

## 🚀 Project Journey: What Has Been Done Till Now

The following chronicle details the comprehensive work completed across all engineering phases from project inception to its current fully operational state:

```
[Phase 1: Architecture & Specs] ──► [Phase 2: Rust Systems Core] ──► [Phase 3: Python ML & ONNX Export]
                                                                                     │
[Phase 6: Presentation & Assets] ◄── [Phase 5: React Glass Console] ◄── [Phase 4: SQLite Event Store]
               │
               ▼
[Phase 7: End-to-End Testing & Comprehensive Security Audit]
               │
               ▼
[Phase 8: Security Hardening & Command Safety Remediation]
               │
               ▼
[Phase 9: 16-Level E2E Verification & Production Readiness Certification]
```

### ✅ Phase 1: Architectural Definition & Formal System Specifications
- Authored **8 comprehensive specification documents** standardizing every facet of the platform:
  - `01_Product_Requirements_Document.md`: Vision, user personas, operational requirements, and functional scope.
  - `02_Technical_Requirements_Document.md`: Tech stack justifications (Rust vs Go vs C++, Tauri vs Electron, ONNX vs PyTorch), latency benchmarks, and performance targets.
  - `03_App_Flow_Document.md`: Navigation graph, state machine, and interaction logic.
  - `04_Database_Schema_Document.md`: Formal DDL for 14 normalized SQLite tables with foreign key cascades and index designs.
  - `05_UI_UX_Design_Document.md`: Cyberpunk glassmorphic design system, WCAG AA compliance, color tokens, and layout hierarchy.
  - `06_Implementation_Plan_Document.md`: 8-phase engineering roadmap and validation criteria.
  - `07_Security_Document.md`: Threat model (STRIDE), data privacy boundaries, and attack surface mitigations.
  - `08_App_Flow_Diagram.md`: Visual state transition specifications.

### ✅ Phase 2: Native Rust Core & Windows System Telemetry Engine
- Implemented `sentinel-ai/src-tauri/src/monitor.rs` using `sysinfo` to extract live process trees, CPU ratios, RAM utilization, and parent-child PID links.
- Implemented `sentinel-ai/src-tauri/src/network_scanner.rs`:
  - Active ARP subnet probing and sweep to discover local network endpoints.
  - `ipconfig` parsing for adapter details, subnet masks, and default gateways.
  - Wi-Fi link analysis via `netsh wlan show interfaces` (SSID, signal strength percentage, PHY receive rate).
  - IEEE OUI MAC prefix lookup table matching device vendors (Apple, Samsung, Realtek, Intel, Google, Raspberry Pi, etc.).
- Implemented `sentinel-ai/src-tauri/src/persistence_scanner.rs`:
  - Windows Registry scanning of `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and `HKLM` startup keys.
  - Startup Folder inspection (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`) to detect persistence droppers.
- Built live socket correlation via `netstat -ano` in `lib.rs` mapping 5-tuple network flows to active process PIDs.
- Implemented immediate active response primitives:
  - `terminate_process`: Native process killing via `taskkill /F /PID <pid>`.
  - `block_ip`: Instant firewall outbound blocking rule creation via `netsh advfirewall firewall add rule`.
  - `add_allowlist_entry`: User exception management persisted to SQLite.

### ✅ Phase 3: Machine Learning Pipeline & Embedded ONNX Inference
- Created `sentinel-ai/ml/train_model.py`:
  - Implemented 10-dimensional behavioral feature vector (`is_signed`, `path_reputation`, `entropy`, `registry_writes_sec`, `outbound_conn_sec`, `file_writes_sec`, `cpu_usage`, `memory_mb`, `threat_intel_match`, `has_autorun`).
  - Trained an ensemble **Random Forest Classifier** capable of categorizing processes into 5 classes: `Normal`, `PUA`, `Ransomware-like`, `Trojan`, and `Unknown-suspicious`.
  - Exported the trained model via `skl2onnx` into `sentinel-ai/src-tauri/models/detector.onnx`.
  - Implemented a model card generator documenting training parameters, confusion matrix, precision, recall, and weighted F1 score (0.8536).
- Embedded the ONNX model into Rust via `ort` (ONNX Runtime v2.0) in `detector.rs`:
  - Sub-millisecond inference (< 2.4 ms per evaluation).
  - Real-time Shannon file entropy calculation (`compute_file_entropy`) on binary headers to spot packed/encrypted payloads.
  - Directory path reputation heuristics (`compute_path_reputation`) prioritizing System32 over user-writable AppData/Temp paths.
  - **Explainable AI (XAI)**: Generates human-readable, SHAP-style feature attribution breakdowns explaining *why* an alert was triggered.
  - Heuristic fallback engine ensuring safety even if the ONNX model binary is missing.

### ✅ Phase 4: Local Forensic Store & SQLite Engine
- Implemented `sentinel-ai/src-tauri/src/database.rs` managing a localized SQLite database (`sentinel.db`) in WAL (Write-Ahead Logging) mode.
- Created all 14 normalized tables: `processes`, `process_events`, `network_flows`, `devices`, `device_sightings`, `registry_events`, `file_events`, `usb_events`, `threat_intel_indicators`, `alerts`, `responses`, `timeline_events`, `settings`, and `allowlist`.
- Built continuous background persistence thread in `lib.rs` that polls processes every 3 seconds, scores them with the ONNX detector, and logs alerts if risk exceeds the user-configured threshold.
- Implemented full **NIST SP 800-61 Rev. 2** forensic bundle exporter (`export_incident_bundle`) generating structured JSON audit packages.

### ✅ Phase 5: Modern Glassmorphic Cyber Console UI
- Built a React 18 + TypeScript + Vite frontend with **10 specialized screens**:
  1. `Dashboard.tsx`: High-level security posture, live CPU load chart, MITRE heatmap, bandwidth gauges, active threat cards.
  2. `ProcessMonitor.tsx`: Searchable process table with risk meters, signed badges, and deep inspection drawer.
  3. `NetworkMonitor.tsx`: Active socket flows, top destination bandwidth bar chart, and protocol distributions.
  4. `Devices.tsx`: Dual-mode network view with **Wi-Fi Network Topology Tree View** and Card Grid, SSID signal telemetry, and port discovery.
  5. `Persistence.tsx`: Windows Registry Run keys, Startup folder binaries, and risk scoring.
  6. `Alerts.tsx`: MITRE ATT&CK tagged triage feed with one-click `taskkill` and `allowlist` action triggers.
  7. `Timeline.tsx`: Unified chronological attack timeline across process, network, device, and response events.
  8. `IncidentExport.tsx`: NIST SP 800-61 incident package generator with date-range filters and live JSON export download.
  9. `ModelInfo.tsx`: Live ML Model Card displaying feature importances, confusion matrix, and XAI descriptions.
  10. `Settings.tsx`: Alert threshold sliders, auto-response toggles, retention windows, and threat feed managers.
- Created reusable components:
  - `Sidebar.tsx`: Navigation bar with dynamic section labels and alert badge counters.
  - `MitreHeatmap.tsx`: Visual matrix of MITRE ATT&CK techniques with live risk scores.
- Implemented ultra-premium styling in `global.css` with custom CSS variables, glassmorphic blurs, animated badges, and responsive tables.

### ✅ Phase 6: Seamless Dual-Mode Architecture (Live Tauri vs Browser Mock)
- Built `sentinel-ai/src/services/liveData.ts` and `deviceScanner.ts`:
  - Automatically checks `(window).__TAURI__`.
  - **Desktop Mode**: Invokes native Rust commands (`get_system_stats`, `get_processes`, `scan_network`, `terminate_process`, etc.).
  - **Browser Mode**: Seamlessly falls back to rich, realistic simulated mock data (`mockData.ts`) so UI design and demonstrations can be run on any machine without compiling Rust.

### ✅ Phase 7: Professional Capstone Presentation & Visual Assets
- Created a complete corporate PowerPoint slide deck: `Sentinel_AI_Final_Presentation.pptx`.
- Built an automated PowerPoint generator script `sentinel-ai/generate_final_ppt.cjs` using `pptxgenjs` to produce a **13-slide 16:9 widescreen presentation**:
  - Slide 1: Title & Team Credentials (Tanmay Gawali, Divij Kulkarni, Soham Wadale, Ananya Kaushik).
  - Slide 2: The Endpoint Security Challenge & Industry Vulnerabilities.
  - Slide 3: Team Role Allocation & Technical Ownership.
  - Slide 4: High-Level System Architecture.
  - Slide 5: Module 1 — Real-Time Process & Behavior Engine.
  - Slide 6: Module 2 — Embedded ONNX AI Threat Classifier.
  - Slide 7: Module 3 — Network Flow Monitor & Subnet Scanner.
  - Slide 8: Module 4 — Windows Registry & Persistence Inspector.
  - Slide 9: Module 5 — Alert Triage & Incident Compliance (MITRE + NIST).
  - Slide 10: UI/UX Architecture & Console Screens.
  - Slide 11: Performance Benchmarks & Operational Safeguards.
  - Slide 12: Product Roadmap & Enterprise Expansion.
  - Slide 13: Project Completion, Thank You & GitHub Repository.
- Developed analysis scripts `analyze_pptx.py` and `extract_text.py` with outputs `analysis_output.txt` and `text_output.txt` verifying slide alignment, colors, typography, and speaker cues.
- Rendered high-resolution workflow diagrams in `flow_diagrams/`:
  - `sentinel_ai_master_flow_diagram.png`
  - `telemetry_detection_flow.png`
  - `alert_triage_flow.png`

### ✅ Phase 8: Security Audit & Command Safety Remediation
- Conducted a thorough multi-agent security audit documenting 40 specific findings across the codebase (`analysis-report.md`).
- Executed end-to-end security hardening and safe command handling:
  - **`CREATE_NO_WINDOW` Flag**: All system commands (`netstat`, `arp`, `ipconfig`, `netsh`, `reg`, `taskkill`, `ping`, `hostname`) in `lib.rs`, `network_scanner.rs`, and `persistence_scanner.rs` enforce `creation_flags(0x08000000)` via `std::os::windows::process::CommandExt`, eliminating console window popping.
  - **Critical Process Protection**: `terminate_process` strictly rejects termination of system-critical PIDs (`0`, `4`) and protected system binaries (`csrss.exe`, `lsass.exe`, `wininit.exe`, `services.exe`, `smss.exe`, `winlogon.exe`, `svchost.exe`, `explorer.exe`, `sentinel-ai.exe`).
  - **IP Input Sanitization**: `block_ip` parses inputs through `std::net::IpAddr`, blocking loopback (`127.0.0.1`), unspecified (`0.0.0.0`), broadcast, and subnet gateway addresses before invoking `netsh advfirewall`.
  - **Settings Key Allowlist**: `get_setting` and `update_setting` enforce an explicit whitelist (`alert_threshold`, `auto_response`, `retention_days`, `threat_feeds_enabled`, etc.) preventing arbitrary key tampering.
  - **Tauri v2 Content Security Policy**: `tauri.conf.json` enforces a strict CSP (`default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;`) to block XSS and unauthorized script execution.
  - **React Error Boundary**: Implemented `ErrorBoundary.tsx` wrapping all 10 application routes for graceful failure recovery and instant module retry without app crashes.
  - **Complete Behavioral Feature Wiring**:
    - `outbound_conn_sec`: Computed dynamically from active socket count mapped to PID in `netstat` correlation loop.
    - `file_writes_sec`: Evaluated from delta `written_bytes` process disk usage via `sysinfo`.
    - `has_autorun`: Cross-referenced against scanned registry Run/Startup persistence entries.
  - **Response & Timeline Audit Logging**: Every `terminate_process`, `block_ip`, and `add_allowlist_entry` action is written to both `responses` and `timeline_events` tables.

### ✅ Phase 9: 16-Level E2E Verification & Production Readiness Certification
- Executed an exhaustive 16-tier End-to-End verification campaign across specifications, native Rust backend, SQLite WAL store, ONNX ML engine, live network/device scanners, adversarial red-team controls, safety guardrails, data privacy compliance, concurrency resilience, and UI accessibility:
  - **Live Zero-Mock Isolation**: Verified `NetworkMonitor.tsx` and `Devices.tsx` return purely freshly constructed in-memory Rust structs during live monitoring; guaranteed zero historical SQLite reads and zero fallback to mock arrays in Desktop mode.
  - **Adversarial Resilience**: Defeated path traversal evasion via logical normalization (`normalize_logical_path`), capped file entropy reads at 2 MB to prevent zip-bomb DoS, and sanitized inputs against shell injection (`&`, `;`, `|`).
  - **Data Privacy & GDPR Compliance**: Enforced executable-only inspection filter (`.exe`, `.dll`, etc.) protecting personal documents (`.pdf`, `.docx`, `.xlsx`) from being opened; implemented credential/token scrubbing (`--password=***`, `Bearer ***`) and one-click "Right to Erasure" telemetry purge (`purge_telemetry`).
  - **Database Concurrency & Poison Recovery**: Configured `PRAGMA busy_timeout = 5000;`, `PRAGMA secure_delete = ON;`, and thread-safe mutex recovery (`unwrap_or_else(|p| p.into_inner())`).
  - **Cross-Page State Synchronization**: Integrated custom `sentinel:alerts-updated` window events dynamically updating the sidebar badge across views.
  - **Automated Test Results**: **59 of 59 automated test suites passed (100% pass rate)** with sub-0.05ms inference latency and zero TypeScript compilation errors.
  - Formally documented in [`09_E2E_Testing_and_Verification_Report.md`](./09_E2E_Testing_and_Verification_Report.md).

---

## 💻 Key Features & Implemented Modules

| Module / Screen | Source File | Core Capabilities |
| :--- | :--- | :--- |
| **Security Dashboard** | `Dashboard.tsx` | Real-time threat score gauge, live CPU load history chart (Recharts), KPI cards (CPU, Memory, Processes, Alerts, Devices, Blocks), MITRE heatmap preview, and active threat table. |
| **Process Monitor** | `ProcessMonitor.tsx` | Native process tree enumeration, PID, CPU/RAM utilization, Authenticode digital signature tags, ONNX risk scoring bar, filter chips (All, Suspicious, Unsigned), and deep inspection modal. |
| **Network Flow Monitor** | `NetworkMonitor.tsx` | Active 5-tuple flow capture from `netstat`, socket-to-process correlation, top bandwidth destinations bar chart, protocol distribution cards, and threat-intel matching indicators. |
| **Network Topology & Devices** | `Devices.tsx` | Subnet device discovery via ARP/netsh. Features both an **interactive Wi-Fi Topology Tree View** (Router -> Workstations -> Mobile -> IoT) and **Card Grid**, SSID signal info, and port scans. |
| **Persistence Inspector** | `Persistence.tsx` | Windows Registry Run/RunOnce key scanner (`HKCU`/`HKLM`) and Startup folder watcher to detect reboot persistence droppers with risk scores. |
| **Alert Triage & Remediation** | `Alerts.tsx` | MITRE ATT&CK tagged alert triage list, severity filters, Explainable AI breakdown cards, and one-click response buttons (`taskkill` and `add_allowlist_entry`). |
| **Attack Timeline** | `Timeline.tsx` | Unified chronological stream connecting process births, network flows, device connections, registry alterations, and containment actions. |
| **Incident Forensic Exporter** | `IncidentExport.tsx` | One-click NIST SP 800-61 Rev. 2 structured forensic package exporter generating downloadable JSON bundles with date-range filters. |
| **ML Engine & Model Card** | `ModelInfo.tsx` | Displays Random Forest ONNX architecture parameters, 10 feature importance percentages, confusion matrix, and Explainable AI explanation methodology. |
| **System Settings** | `Settings.tsx` | Adjustable alert score threshold slider (10–95), automated response toggle with safety warning, event retention window (7–180 days), and threat feed management. |
| **MITRE Heatmap Component** | `MitreHeatmap.tsx` | Visual matrix of ATT&CK techniques (T1547, T1059, T1486, T1071, T1055, T1003, T1082, T1021) with alert counts and risk badges. |

---

## 🏗️ System Architecture & Data Pipeline

```
                                  +------------------------------------+
                                  |    Sentinel AI Desktop Console     |
                                  |   (React 18 + TypeScript + Vite)   |
                                  +-----------------+------------------+
                                                    |
                                          IPC (Tauri Commands)
                                                    |
     +----------------------------------------------+----------------------------------------------+
     |                                    Rust Core Native Backend                                 |
     |                                                                                             |
     |   +--------------------+  +---------------------+  +--------------------+  +------------+   |
     |   |   Process Monitor  |  |   Network Scanner   |  |   Device Scanner   |  | Persistence|   |
     |   |  (sysinfo / Win32) |  |  (netstat correlation)  (ARP / netsh / OUI) |  | (Reg Query) |   |
     |   +---------+----------+  +----------+----------+  +---------+----------+  +-----+------+   |
     |             |                        |                       |                   |          |
     |             +------------------------+-----------+-----------+-------------------+          |
     |                                                  |                                          |
     |                                                  v                                          |
     |                                 +----------------+-----------------+                        |
     |                                 |     ONNX ML Detection Engine     |                        |
     |                                 |  (Random Forest / XGBoost Model) |                        |
     |                                 +----------------+-----------------+                        |
     |                                                  |                                          |
     |                                                  v                                          |
     |                                 +----------------+-----------------+                        |
     |                                 |      SQLite Local Data Store     |                        |
     |                                 |      (14 Normalized Tables)      |                        |
     |                                 +----------------+-----------------+                        |
     |                                                  |                                          |
     |                       +--------------------------+--------------------------+               |
     |                       |                                                     |               |
     |                       v                                                     v               |
     |        +--------------+--------------+                       +--------------+--------------+|
     |        |   Active Response Actions   |                       |    NIST SP 800-61 Exporter  ||
     |        |  (taskkill / netsh block)   |                       |  (Standard Forensic Bundles)||
     |        +-----------------------------+                       +-----------------------------+|
     +---------------------------------------------------------------------------------------------+
```

---

## 🧠 Machine Learning Engine & Explainable AI

The embedded AI detection engine evaluates processes using a 10-dimensional behavioral feature vector defined in both `train_model.py` and `detector.rs`:

```rust
pub struct ProcessFeatures {
    pub is_signed: f32,            // 0 or 1: Authenticode signature present
    pub path_reputation: f32,      // 0.0 – 1.0: System32 = 1.0, Temp/Downloads = 0.05
    pub entropy: f32,              // 0.0 – 8.0: Shannon entropy of executable binary
    pub registry_writes_sec: f32,  // Registry key creation/modification rate
    pub outbound_conn_sec: f32,    // Rate of new outbound socket connections
    pub file_writes_sec: f32,      // File modification frequency (ransomware indicator)
    pub cpu_usage: f32,            // CPU utilization percentage
    pub memory_mb: f32,            // RAM consumption in megabytes
    pub threat_intel_match: f32,   // 0 or 1: IOC hash match in threat-intel cache
    pub has_autorun: f32,          // 0 or 1: Startup registry run key persistence
}
```

### Model Performance & Feature Weights:
- **Architecture**: Supervised Random Forest Classifier (200 estimators, max depth 12).
- **Benchmark Accuracy**: **87.0% overall test accuracy**, **Weighted F1 Score: 0.8536**.
- **Top Feature Importances**:
  1. `cpu_usage`: **20.29%** (Sudden spikes indicative of crypto-mining or encryption)
  2. `entropy`: **19.12%** (Shannon entropy > 6.5 flags UPX packed or encrypted binaries)
  3. `path_reputation`: **16.15%** (Execution from temporary or user-writable paths)
  4. `file_writes_sec`: **13.17%** (Massive disk writes indicative of ransomware activity)
  5. `registry_writes_sec`: **12.28%** (Rapid persistence modifications)
- **Explainable AI (XAI)**:
  Rather than giving an opaque score, the detection engine outputs SHAP-style attribution cards detailing why a process was flagged (e.g., *"High entropy (7.21) indicates packed binary"*, *"Path outside trusted system directories"*, *"Spiking CPU usage (84.2%)"*).

---

## 🔄 Dual-Mode Operation: Live vs Simulated

Sentinel AI features an adaptive communication layer implemented in `sentinel-ai/src/services/liveData.ts`:

```mermaid
flowchart TD
    A["Frontend React App Mounts"] --> B{"window.__TAURI__ Present?"}
    B -- "YES (Desktop Tauri App)" --> C["Invoke Rust Backend via IPC"]
    C --> D["sysinfo, netstat, arp, reg query, SQLite"]
    C --> E["Badge: 'LIVE TELEMETRY'"]
    B -- "NO (Browser Vite Dev Mode)" --> F["Fall back to mockData.ts"]
    F --> G["Deterministic Simulated Telemetry"]
    F --> H["Badge: 'MOCK DATA MODE'"]
```

This guarantees that:
1. When launched via `npm run tauri dev`, the app binds to native Windows APIs for real telemetry.
2. When launched via `npm run dev`, developers can test and inspect all 10 pages in standard web browsers without requiring a Windows C++ build environment.

---

## 🗄️ Local Forensic Store & Database Schema

The database engine (`sentinel-ai/src-tauri/src/database.rs`) uses SQLite in **WAL (Write-Ahead Logging)** mode with foreign key integrity enabled:

```sql
-- Core Telemetry Tables
1.  processes               -- Process PID, parent PID, path, SHA-256 hash, signature, first/last seen
2.  process_events          -- Lifecycle events (start, stop, image_load) with CPU/RAM metrics
3.  network_flows           -- 5-tuple socket sessions, byte counts, SNI hostnames via reverse socket/DNS lookup (no TLS decryption), process IDs
4.  devices                 -- Discovered MACs, IP histories, vendors, hostnames, trust statuses
5.  device_sightings        -- Discovery timestamps and methods (ARP, mDNS, active sweep)
6.  registry_events         -- Registry Run/RunOnce key changes, value names, old/new data
7.  file_events             -- Watched directory file creations, edits, and executions
8.  usb_events              -- Removable drive insertion events and scan outcomes
9.  threat_intel_indicators -- Cached malicious IPs, domains, and SHA-256 hashes (abuse.ch)
10. alerts                  -- High-risk alerts with MITRE ATT&CK IDs and XAI explanations
11. responses               -- Remediation actions taken (terminate, block, allowlist)
12. timeline_events         -- Denormalized event feed for high-speed chronological UI queries
13. settings                -- Key-value configuration storage (thresholds, retention, auto-response)
14. allowlist               -- User-approved whitelist rules for binaries, IPs, and MACs
```

---

## 📄 NIST SP 800-61 Incident Forensic Exporter

Sentinel AI implements an automated forensic exporter complying with **NIST SP 800-61 Rev. 2** (*Computer Security Incident Handling Guide*):

1. **Lifecycle Alignment**:
   - **Preparation & Identification**: Gathers all process execution records and initial system state.
   - **Detection & Analysis**: Compiles flagged alerts, ONNX confidence scores, MITRE ATT&CK mappings, and network flows.
   - **Containment, Eradication & Recovery**: Details all manual or automated containment actions executed (`taskkill`, firewall blocks).
2. **Export Format**:
   Generates a standalone, timestamped JSON bundle (`sentinel-incident-bundle-YYYY-MM-DD.json`) ready for direct ingestion by enterprise SIEMs (Splunk, Elastic, Microsoft Sentinel) or manual forensic investigation.

---

## 📸 Visual Workflow Diagrams

The repository includes high-resolution visual workflow diagrams in the [`./flow_diagrams`](./flow_diagrams) folder:

- **Master System Flowchart**: [`./flow_diagrams/sentinel_ai_master_flow_diagram.png`](./flow_diagrams/sentinel_ai_master_flow_diagram.png)  
  *End-to-end architecture from Windows OS telemetry sources to Rust IPC, ONNX ML engine, SQLite database, and React presentation layer.*
- **Telemetry Detection Flow**: [`./flow_diagrams/telemetry_detection_flow.png`](./flow_diagrams/telemetry_detection_flow.png)  
  *Deep dive into process monitoring, entropy calculations, path reputation scoring, and threshold alert generation.*
- **Alert Triage Workflow**: [`./flow_diagrams/alert_triage_flow.png`](./flow_diagrams/alert_triage_flow.png)  
  *Incident response lifecycle from alert generation to MITRE tagging, analyst triage, taskkill/firewall containment, and NIST bundle export.*

---

## 📊 Final Presentation & Documentation Deliverables

A complete academic capstone presentation and documentation suite has been compiled:

### 1. Presentation Deck (`Sentinel_AI_Final_Presentation.pptx`)
- **Format**: 16:9 Widescreen, pixel-perfect alignment.
- **Total Slides**: 13 comprehensive corporate slides.
- **Generator**: Produced programmatically via `sentinel-ai/generate_final_ppt.cjs` using `pptxgenjs`.
- **Validation Scripts**: `analyze_pptx.py` and `extract_text.py` ensuring color harmony (`#0F172A` dark navy and `#F8FAFC` slate white) and verified speaker allocations.

### 2. Complete Documentation Reference (Root Directory)
- 📄 [`01_Product_Requirements_Document.md`](./01_Product_Requirements_Document.md)
- 📄 [`02_Technical_Requirements_Document.md`](./02_Technical_Requirements_Document.md)
- 📄 [`03_App_Flow_Document.md`](./03_App_Flow_Document.md)
- 📄 [`04_Database_Schema_Document.md`](./04_Database_Schema_Document.md)
- 📄 [`05_UI_UX_Design_Document.md`](./05_UI_UX_Design_Document.md)
- 📄 [`06_Implementation_Plan_Document.md`](./06_Implementation_Plan_Document.md)
- 📄 [`07_Security_Document.md`](./07_Security_Document.md)
- 📄 [`08_App_Flow_Diagram.md`](./08_App_Flow_Diagram.md)
- 📄 [`09_E2E_Testing_and_Verification_Report.md`](./09_E2E_Testing_and_Verification_Report.md)

---

## 📁 Directory Structure

```
.
├── 01_Product_Requirements_Document.md    # Product requirements & specifications
├── 02_Technical_Requirements_Document.md  # Technical architecture & dependency specs
├── 03_App_Flow_Document.md                # System navigation & interaction logic
├── 04_Database_Schema_Document.md         # SQLite ERD & 14-table DDL definitions
├── 05_UI_UX_Design_Document.md            # Glassmorphic design tokens & UI hierarchy
├── 06_Implementation_Plan_Document.md     # Multi-phase engineering roadmap
├── 07_Security_Document.md                # STRIDE threat model & privacy controls
├── 08_App_Flow_Diagram.md                 # State machine specifications
├── 09_E2E_Testing_and_Verification_Report.md # Master 16-Level E2E Testing & Verification Report
├── Sentinel_AI_Final_Presentation.pptx   # Official 13-slide 16:9 Capstone Presentation
├── flow_diagrams/                         # High-resolution architectural flowcharts
│   ├── sentinel_ai_master_flow_diagram.png
│   ├── telemetry_detection_flow.png
│   └── alert_triage_flow.png
├── scripts/                               # Presentation & Utility Scripts
│   └── presentation/
│       ├── generate_final_ppt.cjs         # Automated pptxgenjs presentation builder
│       ├── analyze_pptx.py                # Python utility analyzing PPT slide elements
│       ├── extract_text.py                # Python utility extracting text and speaker cues
│       ├── analysis_output.txt            # Shape/color inspection output of PPT
│       └── text_output.txt                # Extracted slide text & speaker script
└── sentinel-ai/                           # Main Application Source Code
    ├── package.json                       # Dependencies (React 18, Tauri v2, Lucide, Recharts)
    ├── vite.config.ts                     # Vite build configuration
    ├── index.html                         # Application HTML root
    ├── ml/                                # Machine Learning Training Pipeline
    │   ├── train_model.py                 # Scikit-learn Random Forest trainer & ONNX exporter
    │   └── requirements.txt               # Python ML dependencies
    ├── src/                               # React 18 + TypeScript UI
    │   ├── App.tsx                        # Client-side router across 10 pages
    │   ├── main.tsx                       # React DOM entrypoint
    │   ├── components/
    │   │   ├── Sidebar.tsx                # Glassmorphic navigation sidebar
    │   │   └── MitreHeatmap.tsx           # MITRE ATT&CK Matrix Heatmap component
    │   ├── pages/
    │   │   ├── Dashboard.tsx              # Executive security dashboard & metrics
    │   │   ├── ProcessMonitor.tsx         # Live process enumeration & risk inspection
    │   │   ├── NetworkMonitor.tsx         # Socket correlation & bandwidth flow monitor
    │   │   ├── Devices.tsx                # Wi-Fi Topology Tree & Subnet inventory
    │   │   ├── Persistence.tsx            # Windows Registry & Startup folder inspector
    │   │   ├── Alerts.tsx                 # MITRE alert triage & response automation
    │   │   ├── Timeline.tsx               # Unified chronological attack timeline
    │   │   ├── IncidentExport.tsx         # NIST SP 800-61 Rev. 2 JSON bundle export
    │   │   ├── ModelInfo.tsx              # ONNX Model Card & Explainable AI verdicts
    │   │   └── Settings.tsx               # Threshold sliders, auto-response & feeds
    │   ├── services/
    │   │   ├── liveData.ts                # Dual-mode Tauri IPC bridge & live telemetry
    │   │   ├── deviceScanner.ts           # ARP probing, netsh parser & OUI vendor lookup
    │   │   └── mockData.ts                # Deterministic fallback simulation data
    │   └── styles/
    │       └── global.css                 # Cyberpunk glassmorphism design system
    └── src-tauri/                         # Rust Native Desktop Backend
        ├── Cargo.toml                     # Rust dependencies (sysinfo, rusqlite, ort, tokio)
        ├── tauri.conf.json                # Tauri v2 security, bundle & window specs
        ├── build.rs                       # Tauri native build hook
        ├── capabilities/
        │   └── default.json               # Tauri v2 window capabilities & permissions
        ├── models/
        │   └── detector.onnx              # Embedded binary ONNX machine learning model
        └── src/
            ├── main.rs                    # Rust binary entrypoint
            ├── lib.rs                     # Tauri command handlers, netstat & background threads
            ├── monitor.rs                 # sysinfo process & system telemetry service
            ├── detector.rs                # ONNX Runtime inference & Shannon entropy engine
            ├── network_scanner.rs         # Subnet ARP sweep, Wi-Fi link & OUI vendor resolver
            ├── persistence_scanner.rs     # Windows Registry & startup directory inspector
            └── database.rs                # SQLite WAL storage, 14 tables & forensic exporter
```

---

## ⚙️ Prerequisites & Installation

### Required Environment (for Full Native Build):
1. **Windows 10 / 11 (64-bit)**
2. **Node.js**: `v18.x` or higher (`node -v`)
3. **Rust & Cargo**: `v1.70` or higher (`rustc -v`)
4. **Visual Studio 2022**: With "Desktop Development with C++" workload installed (required for native Rust Windows compilation).
5. **Python**: `v3.9+` (Optional, only needed if modifying and retraining the ML model in `sentinel-ai/ml/`).

---

## 🚀 Quick Start Guide

### 1. Clone the Repository
```bash
git clone https://github.com/Tanmay155-glitch/Sentinal-AI.git
cd Sentinal-AI/sentinel-ai
```

### 2. Install Frontend Dependencies
```bash
npm install
```

### 3. Run Frontend in Mock Mode (Fast Browser UI Inspection)
```bash
npm run dev
```
Open your browser at `http://localhost:1420`. All 10 pages will load instantly using the deterministic simulation feed.

### 4. Run the Full Native Desktop App (Live Windows Telemetry)
```bash
npm run tauri dev
```
*Note: The first run compiles all native Rust crates and initializes the embedded SQLite database. Subsequent launches compile incrementally in seconds.*

### 5. Build Desktop Production Installer
```bash
npm run tauri build
```
Generates an optimized standalone installer under `src-tauri/target/release/bundle/`.

---

## 🔒 Security, Safety & Privacy Controls

- **No TLS/SSL Decryption**: Sentinel AI respects user privacy and never decrypts encrypted web traffic. It inspects only non-intrusive metadata (5-tuple, SNI server names, and flow sizes).
- **100% On-Device AI**: Model inference runs entirely in local memory via ONNX Runtime. No host telemetry, hashes, or logs are transmitted over the internet.
- **Safety Controls on Active Response**:
  - Auto-response (`taskkill` and firewall blocking) is **disabled by default** in settings to prevent service disruption from false positives.
  - Manual remediation requires explicit confirmation in the UI.
- **Operating System Coexistence**: Sentinel AI acts as an analytical endpoint detection layer; it does not replace or disable Windows Defender or certified antivirus engines.

---

## 👥 Team Roles & Engineering Allocation

| Team Member | Project Role | Core Engineering Responsibilities |
| :--- | :--- | :--- |
| **Tanmay Gawali** | **Team Lead & AI Architect** | ONNX ML Model Training, 10-Vector Behavioral Feature Extraction, Explainable AI Engine, Project Roadmap & Presentation Lead. |
| **Divij Kulkarni** | **Rust Core & Systems Engineer** | Tauri v2 IPC Architecture, Native Windows Probing (`sysinfo`, Win32), SQLite 14-Table DDL & Performance Benchmarking. |
| **Soham Wadale** | **Network & Subnet Engineer** | 5-Tuple Network Flow Tracking, Subnet ARP Scanner, IEEE OUI Vendor Lookup, Windows Registry Persistence Inspector. |
| **Ananya Kaushik** | **Frontend Architect & Compliance** | React 18 Glassmorphic Cyber Console, MITRE ATT&CK Alert Matrix, NIST SP 800-61 Rev. 2 Forensic Exporter. |

---

## ⚠️ Disclaimer

**Sentinel AI** is an educational and portfolio-grade Endpoint Detection & Response system built for cybersecurity research, academic demonstration, and endpoint analysis. It should be used as a supplementary security analysis tool alongside standard operating system endpoint protection.

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).
