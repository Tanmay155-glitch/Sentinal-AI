# Sentinel AI — Tauri IPC Command Reference & Troubleshooting Guide

## 📡 Tauri IPC Command Reference

The following table lists every `#[tauri::command]` registered in [`src-tauri/src/lib.rs`](src-tauri/src/lib.rs) and its corresponding TypeScript invocation in [`src/services/liveData.ts`](src/services/liveData.ts) and [`src/services/deviceScanner.ts`](src/services/deviceScanner.ts).

### System Telemetry Commands

| Rust Command | TypeScript Call | Arguments | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `get_system_stats` | `tauriInvoke<SystemStats>("get_system_stats")` | None | `SystemStats` | Returns live CPU %, memory usage, uptime, process count, and network byte counters. |
| `get_processes` | `tauriInvoke<ProcessInfo[]>("get_processes")` | None | `Vec<ProcessInfo>` | Enumerates all active processes with ONNX risk scores, categories, and CPU/RAM metrics. Evaluates behavioral features (`outbound_conn_sec`, `file_writes_sec`, `has_autorun`), persists to SQLite, and generates alerts if risk exceeds threshold. |
| `get_dashboard_data` | `tauriInvoke<DashboardData>("get_dashboard_data")` | None | `DashboardData` | Returns aggregated dashboard stats including open alert count, device count, blocked count, and threat risk level. |

### Network & Device Commands

| Rust Command | TypeScript Call | Arguments | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `scan_network` | `invoke<NetworkScanResult>("scan_network")` | None | `NetworkScanResult` | Executes ARP subnet sweep, `ipconfig /all`, and `netsh wlan show interfaces` with `CREATE_NO_WINDOW` to discover local subnet devices and host Wi-Fi info. Persists discovered hosts to `devices` table. |
| `get_live_connections` | `tauriInvoke<LiveNetFlow[]>("get_live_connections")` | None | `Vec<LiveNetFlow>` | Parses `netstat -ano` output without window flashing to return active TCP/UDP connections correlated to local PIDs. |

### Security & Persistence Commands

| Rust Command | TypeScript Call | Arguments | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `scan_persistence` | `invoke<PersistenceItem[]>("scan_persistence")` | None | `Vec<PersistenceItem>` | Scans Windows Registry Run/RunOnce keys (`HKCU`/`HKLM`) and Startup folder for autostart persistence entries with heuristic risk scoring. |
| `terminate_process` | `invoke("terminate_process", { pid, alertId })` | `pid: u32`, `alertId: Option<i64>` | `String` | Blocks critical PIDs (`0`, `4`) and protected system binaries (`csrss`, `lsass`, `wininit`, `services`, `smss`, `winlogon`, `svchost`, `explorer`, `sentinel-ai`). Executes `taskkill /F /PID` with `CREATE_NO_WINDOW`. Logs outcome to both `responses` and `timeline_events` tables. |
| `block_ip` | `invoke("block_ip", { ip, alertId })` | `ip: String`, `alertId: Option<i64>` | `String` | Parses IP via `std::net::IpAddr`. Strictly rejects loopback (`127.0.0.1`), unspecified (`0.0.0.0`), broadcast, and gateway addresses. Adds outbound block rule via `netsh advfirewall` with `CREATE_NO_WINDOW`. Logs outcome to both `responses` and `timeline_events` tables. |
| `add_allowlist_entry` | `invoke("add_allowlist_entry", { entityType, entityValue, reason })` | `entityType: String`, `entityValue: String`, `reason: String` | `String` | Adds a user-approved exception (`process_hash`, `ip`, `device_mac`) to the `allowlist` table. Logs audit entry to `timeline_events`. |

### Forensic & Historical Data Commands

| Rust Command | TypeScript Call | Arguments | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `get_alert_history` | `tauriInvoke<StoredAlert[]>("get_alert_history")` | None | `Vec<StoredAlert>` | Queries the 100 most recent alerts from SQLite with MITRE ATT&CK technique tags and Explainable AI (XAI) feature attribution cards. |
| `get_timeline_history` | `tauriInvoke<StoredTimelineEvent[]>("get_timeline_history")` | None | `Vec<StoredTimelineEvent>` | Queries the 100 most recent timeline events across process, network, device, alert, and containment categories. |
| `get_device_history` | `tauriInvoke<StoredDevice[]>("get_device_history")` | None | `Vec<StoredDevice>` | Queries all discovered network devices ordered by last seen timestamp. |
| `export_incident_bundle` | `tauriInvoke("export_incident_bundle", { fromTs, toTs })` | `fromTs: i64`, `toTs: i64` | `IncidentBundle` | Compiles a full **NIST SP 800-61 Rev. 2** structured forensic JSON package for the selected epoch time range. |

### Configuration Commands

| Rust Command | TypeScript Call | Arguments | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `get_setting` | `tauriInvoke<string>("get_setting", { key })` | `key: String` | `String` | Reads setting value. Strictly validates key against `ALLOWED_SETTING_KEYS` allowlist. |
| `update_setting` | `tauriInvoke("update_setting", { key, value })` | `key: String`, `value: String` | `()` | Persists configuration setting. Key must match allowlist (`alert_threshold`, `detection_threshold`, `auto_response`, `auto_response_enabled`, `retention_days`, `threat_feeds_enabled`, `scan_interval_seconds`, `device_scan_interval_seconds`). |

---

## 🔧 Troubleshooting & Native Build Tips

### Administrator Privilege Requirements

Several Sentinel AI operations interact directly with the Windows security subsystem and firewall rules:

| Operation | Native Command | Privilege Required | Reason |
| :--- | :--- | :--- | :--- |
| **Host Firewall IP Blocking** | `netsh advfirewall firewall add rule` | **Administrator** | Windows Filtering Platform (WFP) and Windows Defender Firewall rule management requires elevated permissions. |
| **Process Termination** | `taskkill /F /PID <pid>` | **Administrator** | Terminating processes started by other user accounts, elevated installers, or services requires elevated rights. |
| **Subnet ARP Table Sweep** | `arp -a` / `ping -w 200` | Standard User | Can run un-elevated, but Administrator privilege provides faster subnet resolution. |
| **Registry Persistence Scan** | `reg query HKLM\...` | Standard User / Admin | `HKCU` works under standard user; reading protected `HKLM` keys requires elevation on hardened enterprise machines. |

> **Recommended Developer Practice**: When running `npm run tauri dev` or launching the compiled production executable (`sentinel-ai.exe`), right-click PowerShell or the app icon and select **"Run as Administrator"** to ensure all response actions succeed.

---

### Common Build Issues & Solutions

| Symptom | Cause | Solution |
| :--- | :--- | :--- |
| `error[E0433]: failed to resolve: use of undeclared crate or module 'ort'` | Missing ONNX Runtime crate or download failure | Ensure `ort = { version = "2.0.0-rc.13", features = ["download-binaries"] }` is in `src-tauri/Cargo.toml`. Run `cargo clean` and rebuild with an active internet connection. |
| `ONNX model not found at models/detector.onnx` | Model file missing from build path | Ensure `src-tauri/models/detector.onnx` exists. If missing, retrain via `python ml/train_model.py --synthetic --output src-tauri/models/detector.onnx`. |
| `Netsh error: The requested operation requires elevation (Run as administrator)` | User attempted to block an IP without admin rights | Restart the app or terminal session with elevated Administrator privileges. |
| `Cannot terminate protected system process: svchost.exe (PID ...)` | Safety protection blocked taskkill | This is an expected safety guard. Critical system processes (`csrss`, `lsass`, `wininit`, `services`, `explorer`, `svchost`) are intentionally protected against termination. |
| Vite dev server shows simulated telemetry | App running in browser mode | Normal behavior. Running `npm run dev` accesses the webview in browser mode (using deterministic simulation). Use `npm run tauri dev` for live native Windows telemetry. |
| First `cargo build` or `npm run tauri dev` takes 3–5 minutes | Initial compilation of C/C++ dependencies | Normal for Rust projects compiling `sysinfo`, `rusqlite`, and `ort` from source. Subsequent builds are incremental and take seconds. |

---

## 🤖 Retraining the ONNX Model

To update the machine learning threat classifier with new labeled datasets:

```bash
cd sentinel-ai/ml
pip install -r requirements.txt
python train_model.py --synthetic --output ../src-tauri/models/detector.onnx
```

Once exported, the model card (`src-tauri/models/detector_model_card.json`) is automatically updated with the latest confusion matrix, weighted F1 score, and feature importance breakdown.
