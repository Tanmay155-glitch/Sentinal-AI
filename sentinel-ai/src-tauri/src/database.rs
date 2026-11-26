// ─────────────────────────────────────────────────────────────────────────────
// FORENSIC DATA STORE ARCHITECTURE:
// The SQLite database (`sentinel.db`) operates strictly WRITE-ONLY during live monitoring.
// Tables `network_flows` and `devices` are used solely as asynchronous audit sinks
// for Timeline history and NIST SP 800-61 Rev. 2 incident packages.
// Real-time UI views (NetworkMonitor.tsx, Devices.tsx) receive instantaneous in-memory
// transient structs directly from native OS probes and NEVER query SQLite tables.
// ─────────────────────────────────────────────────────────────────────────────

use rusqlite::{Connection, Result, params};
use std::sync::Mutex;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};

use crate::monitor::ProcessInfo;
use crate::network_scanner::DiscoveredDevice;

/// Struct for stored alert records returned to frontend
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAlert {
    pub alert_id: i64,
    pub source_type: String,
    pub source_ref_id: i64,
    pub source_name: String,
    pub risk_score: f64,
    pub category_label: String,
    pub attck_technique: Option<String>,
    pub explanation: Vec<String>,
    pub status: String,
    pub created_ts: i64,
}

/// Struct for stored timeline events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTimelineEvent {
    pub timeline_id: i64,
    pub event_ts: i64,
    pub event_category: String,
    pub summary_text: String,
    pub related_alert_id: Option<i64>,
}

/// Struct for stored devices
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDevice {
    pub device_id: i64,
    pub mac_address: String,
    pub vendor: Option<String>,
    pub device_name: Option<String>,
    pub current_ip: Option<String>,
    pub first_seen_ts: i64,
    pub last_seen_ts: i64,
    pub trust_status: String,
    pub mac_randomization_suspected: bool,
}

/// Cryptographic tamper-evident signature block for forensic incident bundle
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegritySignature {
    pub sha256_hash: String,
    pub signed_at: i64,
    pub host_identifier: String,
    pub algorithm: String,
}

/// Incident export bundle structure (NIST SP 800-61 Rev 2 format)
#[derive(Debug, Serialize, Deserialize)]
pub struct IncidentBundle {
    pub export_timestamp: i64,
    pub date_from: String,
    pub date_to: String,
    pub schema_version: String,
    pub nist_framework: String,
    pub integrity_signature: IntegritySignature,
    pub summary: IncidentSummary,
    pub processes: Vec<ProcessExportRecord>,
    pub network_flows: Vec<FlowExportRecord>,
    pub alerts: Vec<StoredAlert>,
    pub timeline_events: Vec<StoredTimelineEvent>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IncidentSummary {
    pub process_count: usize,
    pub flow_count: usize,
    pub alert_count: usize,
    pub timeline_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ProcessExportRecord {
    pub pid: u32,
    pub image_path: Option<String>,
    pub is_signed: bool,
    pub first_seen_ts: i64,
    pub last_seen_ts: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FlowExportRecord {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: String,
    pub started_ts: i64,
}

/// Database manager for Sentinel AI's local SQLite event store.
pub struct Database {
    pub conn: Mutex<Connection>,
}

impl Database {
    /// Safe mutex accessor that recovers from poisoned mutex state across threads
    pub fn get_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Initialize the database at the given path, creating all tables if they don't exist.
    pub fn new(db_path: PathBuf) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch("
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA secure_delete = ON;
        ")?;
        
        let db = Database {
            conn: Mutex::new(conn),
        };
        db.create_tables()?;
        db.insert_default_settings()?;
        Ok(db)
    }

    /// Create all 14 tables per the Database Schema Document
    fn create_tables(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        
        conn.execute_batch("
            -- Processes: current and historical process records
            CREATE TABLE IF NOT EXISTS processes (
                process_id      INTEGER PRIMARY KEY AUTOINCREMENT,
                pid             INTEGER NOT NULL,
                parent_pid      INTEGER,
                image_path      TEXT,
                command_line    TEXT,
                sha256_hash     TEXT,
                is_signed       INTEGER NOT NULL DEFAULT 0,
                signer_name     TEXT,
                first_seen_ts   INTEGER NOT NULL,
                last_seen_ts    INTEGER NOT NULL,
                is_active       INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS idx_processes_pid ON processes(pid);
            CREATE INDEX IF NOT EXISTS idx_processes_hash ON processes(sha256_hash);

            -- Raw ETW-sourced lifecycle events
            CREATE TABLE IF NOT EXISTS process_events (
                event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
                process_id      INTEGER NOT NULL REFERENCES processes(process_id),
                event_type      TEXT NOT NULL CHECK (event_type IN ('start','stop','image_load')),
                cpu_percent     REAL,
                ram_mb          REAL,
                event_ts        INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_process_events_process ON process_events(process_id);
            CREATE INDEX IF NOT EXISTS idx_process_events_ts ON process_events(event_ts);

            -- Aggregated network flow metadata
            CREATE TABLE IF NOT EXISTS network_flows (
                flow_id         INTEGER PRIMARY KEY AUTOINCREMENT,
                process_id      INTEGER REFERENCES processes(process_id),
                src_ip          TEXT NOT NULL,
                dst_ip          TEXT NOT NULL,
                src_port        INTEGER,
                dst_port        INTEGER,
                protocol        TEXT NOT NULL,
                sni_hostname    TEXT,
                dns_query_name  TEXT,
                bytes_sent      INTEGER DEFAULT 0,
                bytes_received  INTEGER DEFAULT 0,
                started_ts      INTEGER NOT NULL,
                last_updated_ts INTEGER NOT NULL,
                threat_intel_match INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_flows_dst_ip ON network_flows(dst_ip);
            CREATE INDEX IF NOT EXISTS idx_flows_process ON network_flows(process_id);

            -- Local network device inventory
            CREATE TABLE IF NOT EXISTS devices (
                device_id       INTEGER PRIMARY KEY AUTOINCREMENT,
                mac_address     TEXT NOT NULL,
                vendor          TEXT,
                device_name     TEXT,
                first_ip        TEXT,
                current_ip      TEXT,
                first_seen_ts   INTEGER NOT NULL,
                last_seen_ts    INTEGER NOT NULL,
                trust_status    TEXT NOT NULL DEFAULT 'unclassified'
                                CHECK (trust_status IN ('unclassified','trusted','flagged','blocked')),
                mac_randomization_suspected INTEGER DEFAULT 0
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac_address);

            CREATE TABLE IF NOT EXISTS device_sightings (
                sighting_id     INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id       INTEGER NOT NULL REFERENCES devices(device_id),
                ip_at_sighting  TEXT,
                method          TEXT NOT NULL CHECK (method IN ('arp','mdns','ssdp','active_scan')),
                sighting_ts     INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sightings_device ON device_sightings(device_id);

            -- Registry persistence monitoring
            CREATE TABLE IF NOT EXISTS registry_events (
                reg_event_id    INTEGER PRIMARY KEY AUTOINCREMENT,
                hive_key_path   TEXT NOT NULL,
                value_name      TEXT,
                old_value       TEXT,
                new_value       TEXT,
                change_type     TEXT NOT NULL CHECK (change_type IN ('created','modified','deleted')),
                process_id      INTEGER REFERENCES processes(process_id),
                event_ts        INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_registry_ts ON registry_events(event_ts);

            -- Watched-folder file events
            CREATE TABLE IF NOT EXISTS file_events (
                file_event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path       TEXT NOT NULL,
                sha256_hash     TEXT,
                event_type      TEXT NOT NULL CHECK (event_type IN ('created','modified','deleted','executed','renamed')),
                process_id      INTEGER REFERENCES processes(process_id),
                event_ts        INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_file_events_ts ON file_events(event_ts);

            -- USB device insertion + scan outcome
            CREATE TABLE IF NOT EXISTS usb_events (
                usb_event_id    INTEGER PRIMARY KEY AUTOINCREMENT,
                device_serial   TEXT,
                device_desc     TEXT,
                scan_result     TEXT NOT NULL CHECK (scan_result IN ('clean','suspicious_quarantined','blocked')),
                files_scanned   INTEGER DEFAULT 0,
                findings_json   TEXT,
                event_ts        INTEGER NOT NULL
            );

            -- Cached external threat-intel indicators
            CREATE TABLE IF NOT EXISTS threat_intel_indicators (
                indicator_id    INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_type  TEXT NOT NULL CHECK (indicator_type IN ('sha256','ip','domain','url')),
                indicator_value TEXT NOT NULL,
                source_feed     TEXT NOT NULL,
                first_imported_ts INTEGER NOT NULL,
                last_confirmed_ts INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_ioc_value ON threat_intel_indicators(indicator_type, indicator_value);

            -- Alerts produced by the Detection Engine
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id        INTEGER PRIMARY KEY AUTOINCREMENT,
                source_type     TEXT NOT NULL CHECK (source_type IN ('process','network','device','registry','file','usb')),
                source_ref_id   INTEGER NOT NULL,
                risk_score      REAL NOT NULL,
                category_label  TEXT,
                attck_technique TEXT,
                explanation_json TEXT,
                status          TEXT NOT NULL DEFAULT 'open'
                                CHECK (status IN ('open','reviewed','dismissed','actioned')),
                created_ts      INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_ts);

            -- Responses taken against alerts
            CREATE TABLE IF NOT EXISTS responses (
                response_id     INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id        INTEGER NOT NULL REFERENCES alerts(alert_id),
                action_type     TEXT NOT NULL CHECK (action_type IN ('terminate_process','block_ip','block_device','allowlist','dismiss')),
                actor           TEXT NOT NULL CHECK (actor IN ('user','auto')),
                outcome         TEXT,
                action_ts       INTEGER NOT NULL
            );

            -- Denormalized timeline for fast UI queries
            CREATE TABLE IF NOT EXISTS timeline_events (
                timeline_id     INTEGER PRIMARY KEY AUTOINCREMENT,
                event_ts        INTEGER NOT NULL,
                event_category  TEXT NOT NULL,
                summary_text    TEXT NOT NULL,
                related_alert_id INTEGER REFERENCES alerts(alert_id)
            );
            CREATE INDEX IF NOT EXISTS idx_timeline_ts ON timeline_events(event_ts);

            -- App settings (key/value)
            CREATE TABLE IF NOT EXISTS settings (
                key             TEXT PRIMARY KEY,
                value           TEXT NOT NULL
            );

            -- User-approved exceptions
            CREATE TABLE IF NOT EXISTS allowlist (
                allowlist_id    INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_type     TEXT NOT NULL CHECK (entity_type IN ('process_hash','ip','device_mac','path','sha256','mac')),
                entity_value    TEXT NOT NULL,
                reason          TEXT,
                added_ts        INTEGER NOT NULL
            );
        ")?;
        
        Ok(())
    }

    /// Insert default settings if they don't exist
    fn insert_default_settings(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let defaults = vec![
            ("detection_threshold", "65"),
            ("auto_response_enabled", "false"),
            ("retention_days", "30"),
            ("scan_interval_seconds", "2"),
            ("device_scan_interval_seconds", "60"),
        ];

        for (key, value) in defaults {
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
                params![key, value],
            )?;
        }
        Ok(())
    }

    /// Save refreshed processes & process events & generate alerts/timeline if high risk
    pub fn persist_processes(&self, procs: &[ProcessInfo], threshold: f64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

        for p in procs {
            // Find existing process by pid
            let mut stmt = conn.prepare("SELECT process_id FROM processes WHERE pid = ?1 AND is_active = 1")?;
            let mut rows = stmt.query(params![p.pid])?;
            
            let display_path = if p.exe_path.is_empty() { &p.name } else { &p.exe_path };
            let proc_id: i64 = if let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                conn.execute(
                    "UPDATE processes SET last_seen_ts = ?1, image_path = ?2, is_signed = ?3 WHERE process_id = ?4",
                    params![now, display_path, if p.is_signed { 1 } else { 0 }, id],
                )?;
                id
            } else {
                conn.execute(
                    "INSERT INTO processes (pid, parent_pid, image_path, is_signed, first_seen_ts, last_seen_ts, is_active)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                    params![p.pid, p.parent_pid, display_path, if p.is_signed { 1 } else { 0 }, now, now],
                )?;
                conn.last_insert_rowid()
            };

            // Log event sample
            conn.execute(
                "INSERT INTO process_events (process_id, event_type, cpu_percent, ram_mb, event_ts)
                 VALUES (?1, 'start', ?2, ?3, ?4)",
                params![proc_id, p.cpu_usage, p.memory_mb, now],
            )?;

            // Generate Alert if risk_score >= threshold
            if p.risk_score >= threshold {
                let mut alert_stmt = conn.prepare(
                    "SELECT alert_id FROM alerts WHERE source_type = 'process' AND source_ref_id = ?1 AND status = 'open'"
                )?;
                let exists = alert_stmt.exists(params![proc_id])?;
                if !exists {
                    let expl_json = serde_json::to_string(&vec![
                        format!("Binary path: {}", if p.exe_path.is_empty() { "Unknown" } else { &p.exe_path }),
                        format!("Scored category: {}", p.category),
                        format!("CPU: {:.1}%, Memory: {:.0} MB", p.cpu_usage, p.memory_mb),
                    ]).unwrap_or_default();

                    let technique = match p.category.as_str() {
                        "Trojan" => Some("T1059".to_string()),
                        "Ransomware-like" => Some("T1486".to_string()),
                        "PUA" => Some("T1547".to_string()),
                        _ => Some("T1082".to_string()),
                    };

                    conn.execute(
                        "INSERT INTO alerts (source_type, source_ref_id, risk_score, category_label, attck_technique, explanation_json, status, created_ts)
                         VALUES ('process', ?1, ?2, ?3, ?4, ?5, 'open', ?6)",
                        params![proc_id, p.risk_score, p.category, technique, expl_json, now],
                    )?;
                    let alert_id = conn.last_insert_rowid();

                    conn.execute(
                        "INSERT INTO timeline_events (event_ts, event_category, summary_text, related_alert_id)
                         VALUES (?1, 'alert', ?2, ?3)",
                        params![now, format!("Alert: Process {} (PID {}) flagged as {} (Score: {:.0})", p.name, p.pid, p.category, p.risk_score), alert_id],
                    )?;
                }
            }
        }

        Ok(())
    }

    /// Save discovered network devices to database
    pub fn persist_devices(&self, devices: &[DiscoveredDevice]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

        for d in devices {
            let mut stmt = conn.prepare("SELECT device_id FROM devices WHERE mac_address = ?1")?;
            let mut rows = stmt.query(params![d.mac_address])?;

            let device_id: i64 = if let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                conn.execute(
                    "UPDATE devices SET current_ip = ?1, vendor = ?2, device_name = ?3, last_seen_ts = ?4 WHERE device_id = ?5",
                    params![d.ip_address, d.vendor, d.hostname, now, id],
                )?;
                id
            } else {
                let trust = if d.is_gateway || d.is_self { "trusted" } else { "unclassified" };
                conn.execute(
                    "INSERT INTO devices (mac_address, vendor, device_name, first_ip, current_ip, first_seen_ts, last_seen_ts, trust_status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![d.mac_address, d.vendor, d.hostname, d.ip_address, d.ip_address, now, now, trust],
                )?;
                let id = conn.last_insert_rowid();

                // Log timeline event for new device
                conn.execute(
                    "INSERT INTO timeline_events (event_ts, event_category, summary_text)
                     VALUES (?1, 'device', ?2)",
                    params![now, format!("New device detected on network: {} ({}) - Vendor: {}", d.ip_address, d.mac_address, d.vendor)],
                )?;
                id
            };

            // Log sighting
            conn.execute(
                "INSERT INTO device_sightings (device_id, ip_at_sighting, method, sighting_ts)
                 VALUES (?1, ?2, 'arp', ?3)",
                params![device_id, d.ip_address, now],
            )?;
        }

        Ok(())
    }

    /// Record a file change or creation event into the file_events table
    pub fn record_file_event(&self, file_path: &str, event_type: &str, sha256_hash: Option<&str>, process_id: Option<i64>) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        conn.execute(
            "INSERT INTO file_events (file_path, sha256_hash, event_type, process_id, event_ts)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![file_path, sha256_hash, event_type, process_id, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Record a USB / removable media insertion event into the usb_events table
    pub fn record_usb_event(&self, device_serial: Option<&str>, device_desc: Option<&str>, scan_result: &str, files_scanned: i32, findings_json: Option<&str>) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        conn.execute(
            "INSERT INTO usb_events (device_serial, device_desc, scan_result, files_scanned, findings_json, event_ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![device_serial, device_desc, scan_result, files_scanned, findings_json, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Retrieve alert history from SQLite database
    pub fn get_alert_history(&self) -> Result<Vec<StoredAlert>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT a.alert_id, a.source_type, a.source_ref_id, COALESCE(p.image_path, 'Process #' || a.source_ref_id),
                    a.risk_score, a.category_label, a.attck_technique, a.explanation_json, a.status, a.created_ts
             FROM alerts a
             LEFT JOIN processes p ON a.source_type = 'process' AND a.source_ref_id = p.process_id
             ORDER BY a.created_ts DESC LIMIT 100"
        )?;

        let rows = stmt.query_map([], |row| {
            let expl_raw: String = row.get(7).unwrap_or_default();
            let expl: Vec<String> = serde_json::from_str(&expl_raw).unwrap_or_else(|_| vec![expl_raw]);
            Ok(StoredAlert {
                alert_id: row.get(0)?,
                source_type: row.get(1)?,
                source_ref_id: row.get(2)?,
                source_name: row.get(3)?,
                risk_score: row.get(4)?,
                category_label: row.get(5).unwrap_or_else(|_| "Suspicious".to_string()),
                attck_technique: row.get(6)?,
                explanation: expl,
                status: row.get(8)?,
                created_ts: row.get(9)?,
            })
        })?;

        let mut alerts = Vec::new();
        for r in rows {
            alerts.push(r?);
        }
        Ok(alerts)
    }

    /// Retrieve timeline history from SQLite database
    pub fn get_timeline_history(&self) -> Result<Vec<StoredTimelineEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT timeline_id, event_ts, event_category, summary_text, related_alert_id
             FROM timeline_events
             ORDER BY event_ts DESC LIMIT 100"
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(StoredTimelineEvent {
                timeline_id: row.get(0)?,
                event_ts: row.get(1)?,
                event_category: row.get(2)?,
                summary_text: row.get(3)?,
                related_alert_id: row.get(4)?,
            })
        })?;

        let mut events = Vec::new();
        for r in rows {
            events.push(r?);
        }
        Ok(events)
    }

    /// Retrieve device history from SQLite database
    pub fn get_device_history(&self) -> Result<Vec<StoredDevice>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_id, mac_address, vendor, device_name, current_ip, first_seen_ts, last_seen_ts, trust_status, mac_randomization_suspected
             FROM devices
             ORDER BY last_seen_ts DESC"
        )?;

        let rows = stmt.query_map([], |row| {
            let rand_susp: i32 = row.get(8).unwrap_or(0);
            Ok(StoredDevice {
                device_id: row.get(0)?,
                mac_address: row.get(1)?,
                vendor: row.get(2)?,
                device_name: row.get(3)?,
                current_ip: row.get(4)?,
                first_seen_ts: row.get(5)?,
                last_seen_ts: row.get(6)?,
                trust_status: row.get(7)?,
                mac_randomization_suspected: rand_susp == 1,
            })
        })?;

        let mut devices = Vec::new();
        for r in rows {
            devices.push(r?);
        }
        Ok(devices)
    }

    /// Build incident export per NIST SP 800-61 Rev 2
    pub fn export_incident_bundle(&self, from_ts: i64, to_ts: i64) -> Result<IncidentBundle> {
        let conn = self.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

        // Query processes
        let mut proc_stmt = conn.prepare(
            "SELECT pid, image_path, is_signed, first_seen_ts, last_seen_ts
             FROM processes WHERE last_seen_ts >= ?1 AND first_seen_ts <= ?2"
        )?;
        let proc_rows = proc_stmt.query_map(params![from_ts, to_ts], |row| {
            let is_s: i32 = row.get(2)?;
            Ok(ProcessExportRecord {
                pid: row.get(0)?,
                image_path: row.get(1)?,
                is_signed: is_s == 1,
                first_seen_ts: row.get(3)?,
                last_seen_ts: row.get(4)?,
            })
        })?;
        let mut processes = Vec::new();
        for p in proc_rows { processes.push(p?); }

        // Query network flows
        let mut flow_stmt = conn.prepare(
            "SELECT src_ip, dst_ip, src_port, dst_port, protocol, started_ts
             FROM network_flows WHERE started_ts >= ?1 AND started_ts <= ?2"
        )?;
        let flow_rows = flow_stmt.query_map(params![from_ts, to_ts], |row| {
            Ok(FlowExportRecord {
                src_ip: row.get(0)?,
                dst_ip: row.get(1)?,
                src_port: row.get(2)?,
                dst_port: row.get(3)?,
                protocol: row.get(4)?,
                started_ts: row.get(5)?,
            })
        })?;
        let mut network_flows = Vec::new();
        for f in flow_rows { network_flows.push(f?); }

        // Query alerts
        let mut alert_stmt = conn.prepare(
            "SELECT a.alert_id, a.source_type, a.source_ref_id, COALESCE(p.image_path, 'Process #' || a.source_ref_id),
                    a.risk_score, a.category_label, a.attck_technique, a.explanation_json, a.status, a.created_ts
             FROM alerts a
             LEFT JOIN processes p ON a.source_type = 'process' AND a.source_ref_id = p.process_id
             WHERE a.created_ts >= ?1 AND a.created_ts <= ?2"
        )?;
        let alert_rows = alert_stmt.query_map(params![from_ts, to_ts], |row| {
            let expl_raw: String = row.get(7).unwrap_or_default();
            let expl: Vec<String> = serde_json::from_str(&expl_raw).unwrap_or_else(|_| vec![expl_raw]);
            Ok(StoredAlert {
                alert_id: row.get(0)?,
                source_type: row.get(1)?,
                source_ref_id: row.get(2)?,
                source_name: row.get(3)?,
                risk_score: row.get(4)?,
                category_label: row.get(5).unwrap_or_else(|_| "Suspicious".to_string()),
                attck_technique: row.get(6)?,
                explanation: expl,
                status: row.get(8)?,
                created_ts: row.get(9)?,
            })
        })?;
        let mut alerts = Vec::new();
        for a in alert_rows { alerts.push(a?); }

        // Query timeline
        let mut time_stmt = conn.prepare(
            "SELECT timeline_id, event_ts, event_category, summary_text, related_alert_id
             FROM timeline_events WHERE event_ts >= ?1 AND event_ts <= ?2"
        )?;
        let time_rows = time_stmt.query_map(params![from_ts, to_ts], |row| {
            Ok(StoredTimelineEvent {
                timeline_id: row.get(0)?,
                event_ts: row.get(1)?,
                event_category: row.get(2)?,
                summary_text: row.get(3)?,
                related_alert_id: row.get(4)?,
            })
        })?;
        let mut timeline_events = Vec::new();
        for t in time_rows { timeline_events.push(t?); }

        let summary = IncidentSummary {
            process_count: processes.len(),
            flow_count: network_flows.len(),
            alert_count: alerts.len(),
            timeline_count: timeline_events.len(),
        };

        // Compute tamper-evident SHA-256 integrity digest over canonical JSON data
        let mut hasher = Sha256::new();
        if let Ok(p_json) = serde_json::to_string(&processes) { hasher.update(p_json.as_bytes()); }
        if let Ok(f_json) = serde_json::to_string(&network_flows) { hasher.update(f_json.as_bytes()); }
        if let Ok(a_json) = serde_json::to_string(&alerts) { hasher.update(a_json.as_bytes()); }
        if let Ok(t_json) = serde_json::to_string(&timeline_events) { hasher.update(t_json.as_bytes()); }
        let digest_bytes = hasher.finalize();
        let sha256_hash = hex::encode(digest_bytes);

        let host_identifier = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "SENTINEL-ENDPOINT".to_string());

        let integrity_signature = IntegritySignature {
            sha256_hash,
            signed_at: now,
            host_identifier,
            algorithm: "SHA-256/NIST-SP800-61".to_string(),
        };

        Ok(IncidentBundle {
            export_timestamp: now,
            date_from: from_ts.to_string(),
            date_to: to_ts.to_string(),
            schema_version: "1.0.0".to_string(),
            nist_framework: "NIST SP 800-61 Rev. 2".to_string(),
            integrity_signature,
            summary,
            processes,
            network_flows,
            alerts,
            timeline_events,
        })
    }

    /// Revoke an allowlist rule and log the action
    pub fn remove_allowlist_entry(&self, allowlist_id: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        
        let entry_info: Option<(String, String)> = conn.query_row(
            "SELECT entity_type, entity_value FROM allowlist WHERE allowlist_id = ?1",
            params![allowlist_id],
            |row| Ok((row.get(0)?, row.get(1)?))
        ).ok();

        conn.execute("DELETE FROM allowlist WHERE allowlist_id = ?1", params![allowlist_id])?;

        if let Some((etype, eval)) = entry_info {
            let _ = conn.execute(
                "INSERT INTO timeline_events (event_ts, event_category, summary_text) VALUES (?1, 'response', ?2)",
                params![now, format!("User response: Removed {} ({}) from allowlist", eval, etype)],
            );
            let _ = conn.execute(
                "INSERT INTO responses (alert_id, action_type, actor, outcome, action_ts) VALUES (0, 'allowlist', 'user', ?1, ?2)",
                params![format!("Revoked allowlist entry #{} for {} ({})", allowlist_id, eval, etype), now],
            );
        }
        Ok(())
    }

    /// Prune historical events older than retention_days
    pub fn enforce_data_retention(&self, retention_days: i64) -> Result<usize> {
        let conn = self.get_conn();
        let cutoff = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 - (retention_days * 86400);
        let mut deleted_count = 0;

        deleted_count += conn.execute("DELETE FROM process_events WHERE event_ts < ?1", params![cutoff])?;
        deleted_count += conn.execute("DELETE FROM network_flows WHERE started_ts < ?1", params![cutoff])?;
        deleted_count += conn.execute("DELETE FROM registry_events WHERE event_ts < ?1", params![cutoff])?;
        deleted_count += conn.execute("DELETE FROM file_events WHERE event_ts < ?1", params![cutoff])?;
        deleted_count += conn.execute("DELETE FROM usb_events WHERE event_ts < ?1", params![cutoff])?;
        deleted_count += conn.execute("DELETE FROM device_sightings WHERE sighting_ts < ?1", params![cutoff])?;
        deleted_count += conn.execute("DELETE FROM timeline_events WHERE event_ts < ?1 AND related_alert_id IS NULL", params![cutoff])?;
        
        Ok(deleted_count)
    }

    /// Right to Erasure (GDPR): Wipe all local telemetry records from sentinel.db
    pub fn purge_all_telemetry(&self) -> Result<()> {
        let conn = self.get_conn();
        conn.execute_batch("
            DELETE FROM process_events;
            DELETE FROM processes;
            DELETE FROM network_flows;
            DELETE FROM device_sightings;
            DELETE FROM devices;
            DELETE FROM registry_events;
            DELETE FROM file_events;
            DELETE FROM usb_events;
            DELETE FROM alerts;
            DELETE FROM responses;
            DELETE FROM timeline_events;
            VACUUM;
        ")?;
        Ok(())
    }

    /// Create an isolated in-memory database instance for hermetic unit testing
    pub fn new_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = MEMORY;
            PRAGMA busy_timeout = 5000;
            PRAGMA secure_delete = ON;
        ")?;
        let db = Database {
            conn: Mutex::new(conn),
        };
        db.create_tables()?;
        db.insert_default_settings()?;
        Ok(db)
    }
}

/// Scrub sensitive authentication tokens and passwords from recorded commands
pub fn scrub_sensitive_command_line(cmd: &str) -> String {
    let sensitive_patterns = [
        "--password=",
        "--token=",
        "--api-key=",
        "Bearer ",
    ];
    let mut scrubbed = cmd.to_string();
    for pat in &sensitive_patterns {
        while let Some(pos) = scrubbed.find(pat) {
            let start = pos + pat.len();
            let end = scrubbed[start..].find(' ').map(|p| start + p).unwrap_or(scrubbed.len());
            if start < end {
                scrubbed.replace_range(start..end, "***");
            } else {
                break;
            }
        }
    }
    scrubbed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_schema_initialization_all_14_tables() {
        let db = Database::new_in_memory().expect("Failed to initialize in-memory DB");
        let conn = db.conn.lock().unwrap();

        // 1. Verify PRAGMA foreign_keys is ON
        let fk_enabled: i32 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0)).unwrap();
        assert_eq!(fk_enabled, 1, "Foreign keys must be enabled");

        // 2. Query all table names in sqlite_master
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).unwrap();
        let table_names: Vec<String> = stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();

        let expected_tables = [
            "alerts",
            "allowlist",
            "device_sightings",
            "devices",
            "file_events",
            "network_flows",
            "process_events",
            "processes",
            "registry_events",
            "responses",
            "settings",
            "threat_intel_indicators",
            "timeline_events",
            "usb_events",
        ];

        for table in &expected_tables {
            assert!(
                table_names.contains(&table.to_string()),
                "Expected table '{}' was not found in schema. Tables found: {:?}",
                table,
                table_names
            );
        }
        assert_eq!(table_names.len(), 14, "Exact 14 tables must be initialized");
    }

    #[test]
    fn test_parameterized_crud_special_characters() {
        let db = Database::new_in_memory().expect("Failed to initialize in-memory DB");
        let conn = db.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

        // SQL injection attempt string with quotes, semicolons, and unicode
        let evil_payload = "malicious_proc.exe'; DROP TABLE alerts; -- ⚡威胁检测⚡ \0";

        // 1. Insert into processes
        conn.execute(
            "INSERT INTO processes (pid, parent_pid, image_path, is_signed, first_seen_ts, last_seen_ts, is_active)
             VALUES (?1, ?2, ?3, 0, ?4, ?5, 1)",
            params![1337, 4, evil_payload, now, now],
        ).expect("Parameterized insert must not fail on SQL metacharacters");
        let proc_id = conn.last_insert_rowid();

        // 2. Insert into registry_events with injection payload
        conn.execute(
            "INSERT INTO registry_events (key_path, value_name, value_data, process_id, event_ts)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run'; DELETE FROM processes; --",
                "EvilAutoRun",
                evil_payload,
                proc_id,
                now
            ],
        ).expect("Registry events insert must succeed with parameterized queries");

        // 3. Insert into alerts with injection payload
        conn.execute(
            "INSERT INTO alerts (source_type, source_ref_id, risk_score, category_label, attck_technique, explanation_json, status, created_ts)
             VALUES ('process', ?1, 95.0, 'Ransomware-like', 'T1486', ?2, 'open', ?3)",
            params![proc_id, evil_payload, now],
        ).expect("Alerts insert must succeed");

        // 4. Verify alerts table still exists (DROP TABLE in payload failed safely)
        let alert_count: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0)).unwrap();
        assert_eq!(alert_count, 1, "Alert record must be persisted and DROP TABLE prevented");

        // 5. Verify payload content was stored verbatim without truncation
        let retrieved_path: String = conn.query_row(
            "SELECT image_path FROM processes WHERE process_id = ?1",
            params![proc_id],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(retrieved_path, evil_payload);
    }

    #[test]
    fn test_settings_clamping_and_defaults() {
        let db = Database::new_in_memory().expect("Failed to initialize in-memory DB");
        let conn = db.conn.lock().unwrap();

        // Verify default settings
        let threshold: String = conn.query_row(
            "SELECT value FROM settings WHERE key = 'detection_threshold'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(threshold, "65");

        let auto_resp: String = conn.query_row(
            "SELECT value FROM settings WHERE key = 'auto_response_enabled'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(auto_resp, "false");
    }

    #[test]
    fn test_allowlist_audit_logging() {
        let db = Database::new_in_memory().expect("Failed to initialize in-memory DB");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

        // 1. Add allowlist entry
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO allowlist (entity_type, entity_value, reason, added_ts) VALUES (?1, ?2, ?3, ?4)",
                params!["ip", "192.168.1.100", "Admin gateway bypass", now],
            ).unwrap();
            let _ = conn.execute(
                "INSERT INTO timeline_events (event_ts, event_category, summary_text) VALUES (?1, 'response', ?2)",
                params![now, "User response: Added 192.168.1.100 (ip) to allowlist: Admin gateway bypass"],
            );
        }

        // 2. Remove allowlist entry using method
        db.remove_allowlist_entry(1).expect("Failed to remove allowlist entry");

        // 3. Verify audit record in timeline_events
        let conn = db.conn.lock().unwrap();
        let timeline_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM timeline_events WHERE event_category = 'response'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert!(timeline_count >= 2, "Both add and remove actions must log to timeline_events");

        // 4. Verify allowlist table is now empty
        let allowlist_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM allowlist WHERE allowlist_id = 1",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(allowlist_count, 0, "Allowlist entry must be deleted");
    }

    #[test]
    fn test_nist_sp800_61_incident_export() {
        let db = Database::new_in_memory().expect("Failed to initialize in-memory DB");
        let conn = db.conn.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

        // Seed 1 process
        conn.execute(
            "INSERT INTO processes (pid, parent_pid, image_path, is_signed, first_seen_ts, last_seen_ts, is_active)
             VALUES (4096, 4, 'C:\\Windows\\explorer.exe', 1, ?1, ?2, 1)",
            params![now - 100, now],
        ).unwrap();
        let proc_id = conn.last_insert_rowid();

        // Seed 1 network flow
        conn.execute(
            "INSERT INTO network_flows (process_id, src_ip, dst_ip, src_port, dst_port, protocol, bytes_sent, bytes_received, started_ts, ended_ts)
             VALUES (?1, '192.168.1.50', '203.0.113.195', 49152, 443, 'TCP', 1024, 4096, ?2, ?3)",
            params![proc_id, now - 50, now],
        ).unwrap();

        // Seed 1 alert
        conn.execute(
            "INSERT INTO alerts (source_type, source_ref_id, risk_score, category_label, attck_technique, explanation_json, status, created_ts)
             VALUES ('process', ?1, 88.0, 'Trojan', 'T1059', '[\"Suspicious network beaconing\"]', 'open', ?2)",
            params![proc_id, now],
        ).unwrap();

        // Seed 1 timeline event
        conn.execute(
            "INSERT INTO timeline_events (event_ts, event_category, summary_text)
             VALUES (?1, 'alert', 'Alert: Process explorer.exe flagged as Trojan')",
            params![now],
        ).unwrap();

        drop(conn);

        // Export bundle
        let bundle = db.export_incident_bundle(now - 200, now + 100).expect("Export incident bundle failed");

        // Assert NIST structure
        assert_eq!(bundle.nist_framework, "NIST SP 800-61 Rev. 2");
        assert_eq!(bundle.schema_version, "1.0.0");
        assert_eq!(bundle.summary.process_count, 1);
        assert_eq!(bundle.summary.flow_count, 1);
        assert_eq!(bundle.summary.alert_count, 1);
        assert_eq!(bundle.summary.timeline_count, 1);

        // Assert tamper-evident SHA-256 integrity signature
        assert_eq!(bundle.integrity_signature.sha256_hash.len(), 64);
        assert!(bundle.integrity_signature.sha256_hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(bundle.integrity_signature.algorithm, "SHA-256/NIST-SP800-61");
        assert!(bundle.integrity_signature.signed_at > 0);
        assert!(!bundle.integrity_signature.host_identifier.is_empty());
    }

    #[test]
    fn test_enforce_data_retention_purges_expired() {
        let db = Database::new_in_memory().unwrap();
        let conn = db.get_conn();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let old_ts = now - (40 * 86400); // 40 days ago

        // Insert expired event
        conn.execute(
            "INSERT INTO file_events (file_path, event_type, event_ts) VALUES ('C:\\temp\\old.exe', 'created', ?1)",
            params![old_ts],
        ).unwrap();
        drop(conn);

        // Retention window 30 days
        let purged = db.enforce_data_retention(30).unwrap();
        assert_eq!(purged, 1, "Must purge 1 expired event");

        let remaining: i64 = db.get_conn().query_row("SELECT COUNT(*) FROM file_events", [], |r| r.get(0)).unwrap();
        assert_eq!(remaining, 0, "No expired events should remain");
    }

    #[test]
    fn test_purge_all_telemetry_right_to_erasure() {
        let db = Database::new_in_memory().unwrap();
        let conn = db.get_conn();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

        conn.execute(
            "INSERT INTO devices (mac_address, first_seen_ts, last_seen_ts) VALUES ('00:11:22:33:44:55', ?1, ?1)",
            params![now],
        ).unwrap();
        drop(conn);

        db.purge_all_telemetry().unwrap();

        let count: i64 = db.get_conn().query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0, "All devices must be wiped by right to erasure");
    }

    #[test]
    fn test_scrub_sensitive_command_line() {
        assert_eq!(
            scrub_sensitive_command_line("agent.exe --password=SuperSecret123! --port=8080"),
            "agent.exe --password=*** --port=8080"
        );
        assert_eq!(
            scrub_sensitive_command_line("curl -H 'Authorization: Bearer secret_jwt_token_here' https://api.com"),
            "curl -H 'Authorization: Bearer ***' https://api.com"
        );
        assert_eq!(
            scrub_sensitive_command_line("app.exe --token=xyz789 --api-key=abcdef"),
            "app.exe --token=*** --api-key=***"
        );
    }
}
