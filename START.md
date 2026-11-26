# 🚀 START HERE — Sentinel AI Quick Launch Guide

> **For first-time setup, running, and understanding the project in under 5 minutes.**

---

## 📌 What is Sentinel AI?

**Sentinel AI** is a next-generation **Endpoint Detection and Response (EDR)** desktop application built as a Semester 7 Capstone Project.

| Layer | Technology |
|---|---|
| Desktop Shell | Tauri v2 (Rust + WebView) |
| Frontend UI | React 18 + TypeScript + Vite |
| AI/ML Engine | ONNX Runtime (C++) — on-device inference |
| Backend Core | Rust (sysinfo, rusqlite, tokio) |
| Database | SQLite (WAL mode, 14 tables) |
| Platform | Windows 10 / 11 (64-bit) |

---

## ⚡ Quickest Way to Start (3 steps)

### Option A — One-Click Launcher (Recommended)
Double-click **`launch-sentinel.bat`** in this folder.

> This starts the Vite dev server and launches the native desktop app automatically.

---

### Option B — Manual Start

**Step 1: Install dependencies** *(only needed once)*
```bash
cd sentinel-ai
npm install
```

**Step 2a: Run in Browser Mode** *(no Rust needed — fastest)*
```bash
cd sentinel-ai
npm run dev
```
Open your browser at: **http://localhost:1420**

All 10 pages load instantly using the deterministic simulation data feed.

**Step 2b: Run as Full Native Desktop App** *(live Windows telemetry)*
```bash
cd sentinel-ai
npm run tauri dev
```
> ⚠️ First run compiles all Rust crates — takes ~3–5 minutes. Subsequent launches are fast.

---

## 🏗️ Build Production Installer

```bash
cd sentinel-ai
npm run tauri build
```
Output: `sentinel-ai/src-tauri/target/release/bundle/`

---

## 📋 Prerequisites

| Requirement | Version | Check Command |
|---|---|---|
| Node.js | v18.x+ | `node -v` |
| Rust + Cargo | v1.70+ | `rustc -V` |
| npm | v9+ | `npm -v` |
| Visual Studio 2022 | With "Desktop dev with C++" | — |
| Windows OS | 10 / 11 (64-bit) | — |
| Python *(optional)* | 3.9+ for ML retraining | `python --version` |

---

## 📁 Project Layout

```
Project/
├── START.md                          ← You are here
├── launch-sentinel.bat               ← One-click launcher (root)
├── README.md                         ← Full project documentation
│
├── sentinel-ai/                      ← Main application source
│   ├── launch-sentinel.bat           ← One-click launcher (app-level)
│   ├── package.json                  ← Node scripts & dependencies
│   ├── src/                          ← React + TypeScript frontend
│   │   ├── pages/                    ← 10 UI pages (Dashboard, Alerts, etc.)
│   │   ├── components/               ← Reusable UI components
│   │   └── services/                 ← Data services (live/mock/scanner)
│   ├── src-tauri/                    ← Rust backend (Tauri)
│   │   ├── src/
│   │   │   ├── main.rs               ← Rust entry point
│   │   │   ├── lib.rs                ← Tauri IPC command handlers
│   │   │   ├── monitor.rs            ← Process & system telemetry
│   │   │   ├── detector.rs           ← ONNX AI inference engine
│   │   │   ├── network_scanner.rs    ← Subnet ARP scanner / OUI resolver
│   │   │   ├── persistence_scanner.rs ← Windows Registry inspector
│   │   │   └── database.rs           ← SQLite 14-table forensic store
│   │   └── models/
│   │       └── detector.onnx         ← Embedded ML model
│   └── ml/
│       └── train_model.py            ← Python ML training script
│
├── models/                           ← Standalone ONNX model copy
├── scripts/                          ← Utility scripts
├── flow_diagrams/                    ← Architecture & flow diagrams (PNG/JPG)
│
└── Docs (Markdown):
    ├── 01_Product_Requirements_Document.md
    ├── 02_Technical_Requirements_Document.md
    ├── 03_App_Flow_Document.md
    ├── 04_Database_Schema_Document.md
    ├── 05_UI_UX_Design_Document.md
    ├── 06_Implementation_Plan_Document.md
    ├── 07_Security_Document.md
    ├── 08_App_Flow_Diagram.md
    └── 09_E2E_Testing_and_Verification_Report.md
```

---

## 🖥️ Application Pages

| Page | Description |
|---|---|
| **Dashboard** | Real-time threat overview, risk scores, system health |
| **Process Monitor** | Live process table with AI threat scores per PID |
| **Alerts** | MITRE ATT&CK tagged alert triage with severity levels |
| **Network Monitor** | 5-tuple flow tracker, active connections map |
| **Devices** | Subnet ARP scanner — discovered network devices |
| **Persistence** | Windows Registry + startup directory inspector |
| **Timeline** | Chronological event timeline with drill-down |
| **Incident Export** | NIST SP 800-61 forensic incident report exporter |
| **Settings** | App config — live/mock mode, auto-response toggles |

---

## 🧠 AI / ML Engine

- **Model**: Random Forest → exported to `detector.onnx`
- **Input**: 10-dimensional behavioral feature vector per process
- **Features**: CPU%, memory, entropy, network activity, parent-child anomalies, directory reputation, etc.
- **Inference**: Sub-millisecond, 100% on-device via ONNX Runtime C++ (no cloud)
- **Retrain**: `cd sentinel-ai && python ml/train_model.py`

---

## 👥 Team

| Member | Role |
|---|---|
| **Tanmay Gawali** | Team Lead & AI/ML Architect |
| **Divij Kulkarni** | Rust Core & Systems Engineer |
| **Soham Wadale** | Network & Subnet Engineer |
| **Ananya Kaushik** | Frontend Architect & Compliance |

---

## 🔗 Repository

**GitHub**: https://github.com/Tanmay155-glitch/Sentinal-AI

---

## ⚠️ Disclaimer

Sentinel AI is an educational and portfolio-grade EDR system built for cybersecurity research and academic demonstration. Use as a supplementary tool alongside standard OS endpoint protection.
