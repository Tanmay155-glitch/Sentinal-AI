# Sentinel AI — Application Source & Developer Guide

<p align="center">
  <strong>Endpoint Threat Detection and Response (EDR) Desktop Application</strong><br>
  Built with <code>Tauri v2</code> • <code>React 18</code> • <code>TypeScript</code> • <code>Rust</code> • <code>ONNX Runtime</code> • <code>SQLite</code>
</p>

---

## 📋 Overview

This directory (`sentinel-ai/`) contains the complete application source code for **Sentinel AI**. It integrates a native **Rust systems core** with an embedded **ONNX C++ machine learning engine**, an embedded **SQLite local forensic database**, and a glassmorphic **React 18 + TypeScript** desktop console.

For a full IPC command reference and build troubleshooting tips, see [**README1.md**](./README1.md).

### Key Capabilities & Implemented Modules

| Module / Screen | Route | Description |
| :--- | :--- | :--- |
| **Dashboard** | `/` | Real-time threat score, live CPU history chart (Recharts), bandwidth gauges, KPI cards, and MITRE heatmap preview. |
| **Process Monitor** | `/processes` | Enumerates active Windows processes, CPU/RAM utilization, Authenticode digital signatures, and ONNX risk scores. |
| **Network Monitor** | `/network` | Captures active 5-tuple socket flows via `netstat`, maps connections to local PIDs, and charts protocol distribution. |
| **Devices & Topology** | `/devices` | Subnet discovery with interactive **Wi-Fi Topology Tree View** and Card Grid, SSID telemetry, and open port scanning. |
| **Persistence** | `/persistence` | Scans Windows Registry Run/RunOnce keys (`HKCU`/`HKLM`) and Startup folder for autostart droppers. |
| **Alerts & Triage** | `/alerts` | MITRE ATT&CK tagged threat alerts with Explainable AI attribution and one-click `taskkill`/`allowlist` controls. |
| **Attack Timeline** | `/timeline` | Unified chronological feed tracking process births, socket connections, device discoveries, and remediation actions. |
| **Incident Exporter** | `/export` | Generates standardized **NIST SP 800-61 Rev. 2** JSON forensic bundles with date-range filters. |
| **ML Engine Info** | `/model-info` | Displays ONNX model metrics (87.0% accuracy, 0.8536 F1), 10 feature importance weights, and confusion matrix. |
| **System Settings** | `/settings` | Configures alert sensitivity thresholds (10–95), auto-response safety toggles, event retention, and threat feeds. |

---

## 🏗️ Architecture

```
Desktop Webview (React 18 + TypeScript + Vite)
           │
           │  IPC (Tauri Commands in lib.rs)
           │
    ┌──────┴─────────────────────────────────┐
    │          Rust Core Services            │
    ├──────────────────┬─────────────────────┤
    │ Process Monitor  │ sysinfo / Win32     │
    │ Network Tracker  │ netstat correlation │
    │ Subnet Scanner   │ ARP / netsh / OUI   │
    │ Persistence      │ Registry / Startup  │
    │ AI Detector      │ ONNX Runtime (ort)  │
    │ Forensic Store   │ SQLite WAL mode     │
    └──────────────────┴─────────────────────┘
```

---

## 🚀 Getting Started

### Prerequisites

- **Node.js** ≥ 18.x (`node -v`)
- **Rust & Cargo** ≥ 1.70 (`rustc -v`)
- **Visual Studio 2022** with Desktop Development with C++ (for native compilation on Windows)
- **Windows 10/11 x64**

### 1. Installation

```bash
cd sentinel-ai
npm install
```

### 2. Development Mode: Browser (Fast UI & Mock Telemetry)

```bash
npm run dev
```
Launches the Vite dev server at `http://localhost:1420`. Uses deterministic simulated data (`services/mockData.ts`) without needing native Rust compilation.

### 3. Development Mode: Full Desktop App (Native Rust Telemetry)

```bash
npm run tauri dev
```
Compiles the native Rust backend, initializes `sentinel.db` in `%LOCALAPPDATA%\sentinel-ai\`, and launches the native Windows desktop application with live telemetry.

### 4. Build Production Desktop Installer

```bash
npm run tauri build
```
Creates an optimized production bundle (`.exe` / `.msi`) in `src-tauri/target/release/bundle/`.

---

## 🔒 Security & Privacy

- **Zero Payload Inspection**: Non-intrusive metadata analysis only (5-tuple, SNI server hostnames via reverse socket/DNS lookup, and byte counts). No TLS/SSL decryption is performed.
- **Local AI Inference**: Evaluated on-device via ONNX Runtime without transmitting telemetry to external cloud servers.
- **Safe Response Operations**: Automated process termination (`taskkill`) and firewall rule addition (`netsh`) are disabled by default, protect critical system processes, and validate all input IP addresses.

---

## 📄 License

MIT License.
