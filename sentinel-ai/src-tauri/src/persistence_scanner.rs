use serde::{Deserialize, Serialize};
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceItem {
    pub name: String,
    pub location_type: String, // "Registry Run Key", "Startup Folder", "Windows Service"
    pub path_or_command: String,
    pub risk_score: f64,
    pub is_suspicious: bool,
    pub explanation: String,
}

/// Evaluates risk for a persistence entry based on path location and command attributes
pub fn evaluate_persistence_risk(path_or_command: &str, is_startup_file: bool, file_name: Option<&str>) -> (f64, bool, String) {
    let lower = path_or_command.to_lowercase();
    let name_lower = file_name.unwrap_or_default().to_lowercase();

    if is_startup_file {
        let is_susp = lower.ends_with(".exe") || name_lower.ends_with(".vbs") || name_lower.ends_with(".bat") || name_lower.ends_with(".ps1");
        let risk = if is_susp { 70.0 } else { 20.0 };
        let expl = if is_susp {
            "Executable or script dropped into Windows Startup directory".to_string()
        } else {
            "File placed in Windows Startup directory".to_string()
        };
        (risk, is_susp, expl)
    } else {
        let is_susp = lower.contains("temp")
            || lower.contains("downloads")
            || lower.contains("appdata")
            || lower.contains("powershell")
            || lower.contains("cmd.exe /c");
        let risk = if is_susp { 75.0 } else { 15.0 };
        let expl = if is_susp {
            "Autorun binary resides in user-writable/temp directory or invokes script interpreter".to_string()
        } else {
            "Standard startup registry entry".to_string()
        };
        (risk, is_susp, expl)
    }
}

/// Enumerate active persistence mechanisms on Windows
pub fn scan_persistence_mechanisms() -> Vec<PersistenceItem> {
    let mut items = Vec::new();

    // 1. Scan Registry Run Keys via reg query
    let run_keys = [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    ];

    for key in run_keys {
        if let Ok(output) = Command::new("reg").args(["query", key]).creation_flags(0x08000000).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with("HKEY_") {
                    continue;
                }
                let parts: Vec<&str> = line.split("    ").filter(|s| !s.is_empty()).collect();
                if parts.len() >= 3 {
                    let name = parts[0].trim().to_string();
                    let val = parts[2].trim().to_string();
                    let (risk, is_susp, expl) = evaluate_persistence_risk(&val, false, None);

                    items.push(PersistenceItem {
                        name,
                        location_type: "Registry Run Key".to_string(),
                        path_or_command: val,
                        risk_score: risk,
                        is_suspicious: is_susp,
                        explanation: expl,
                    });
                }
            }
        }
    }

    // 2. Scan User Startup Folder
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let startup_dir = std::path::Path::new(&appdata)
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        if let Ok(entries) = std::fs::read_dir(startup_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
                let path_str = path.to_string_lossy().to_string();
                let (risk, is_susp, expl) = evaluate_persistence_risk(&path_str, true, Some(&name));
                items.push(PersistenceItem {
                    name,
                    location_type: "Startup Folder".to_string(),
                    path_or_command: path_str,
                    risk_score: risk,
                    is_suspicious: is_susp,
                    explanation: expl,
                });
            }
        }
    }

    items.sort_by(|a, b| b.risk_score.partial_cmp(&a.risk_score).unwrap_or(std::cmp::Ordering::Equal));
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_registry_run_benign() {
        let (risk, is_susp, _) = evaluate_persistence_risk(r"C:\Program Files\Common Files\service.exe", false, None);
        assert_eq!(risk, 15.0);
        assert!(!is_susp);
    }

    #[test]
    fn test_evaluate_registry_run_suspicious_temp() {
        let (risk, is_susp, _) = evaluate_persistence_risk(r"C:\Users\Target\AppData\Local\Temp\updater.exe", false, None);
        assert_eq!(risk, 75.0);
        assert!(is_susp);
    }

    #[test]
    fn test_evaluate_registry_run_powershell_script() {
        let (risk, is_susp, _) = evaluate_persistence_risk(r"powershell.exe -enc AAAA...", false, None);
        assert_eq!(risk, 75.0);
        assert!(is_susp);
    }

    #[test]
    fn test_evaluate_startup_folder_script() {
        let (risk, is_susp, _) = evaluate_persistence_risk(r"C:\Startup\backdoor.vbs", true, Some("backdoor.vbs"));
        assert_eq!(risk, 70.0);
        assert!(is_susp);
    }
}
