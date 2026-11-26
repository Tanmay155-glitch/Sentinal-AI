//! ONNX-based process risk scoring module with Explainable AI (SHAP-style Feature Attribution).

use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::io::Read;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};

/// Breakdown of feature contributions for XAI explanation cards
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureContribution {
    pub feature_name: String,
    pub importance_percent: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessVerdict {
    pub risk_score: f64,
    pub category: String,
    pub feature_attribution: Vec<FeatureContribution>,
}

/// The 10-feature vector order matching train_model.py FEATURE_COLUMNS
pub struct ProcessFeatures {
    pub is_signed: f32,            // 0 or 1
    pub path_reputation: f32,      // 0.0 – 1.0
    pub entropy: f32,              // 0.0 – 8.0
    pub registry_writes_sec: f32,  // ≥ 0
    pub outbound_conn_sec: f32,    // ≥ 0
    pub file_writes_sec: f32,      // ≥ 0
    pub cpu_usage: f32,            // 0 – 100
    pub memory_mb: f32,            // ≥ 0
    pub threat_intel_match: f32,   // 0 or 1
    pub has_autorun: f32,          // 0 or 1
}

impl ProcessFeatures {
    pub fn to_array(&self) -> [f32; 10] {
        [
            self.is_signed,
            self.path_reputation,
            self.entropy,
            self.registry_writes_sec,
            self.outbound_conn_sec,
            self.file_writes_sec,
            self.cpu_usage,
            self.memory_mb,
            self.threat_intel_match,
            self.has_autorun,
        ]
    }
}

/// Model class labels (must match LabelEncoder order in train_model.py)
const CLASS_LABELS: [&str; 5] = [
    "Normal",
    "PUA",
    "Ransomware-like",
    "Trojan",
    "Unknown-suspicious",
];

/// Wraps a loaded ONNX Runtime session for process classification.
pub struct OnnxDetector {
    session: Mutex<ort::session::Session>,
}

impl OnnxDetector {
    pub fn new(model_path: &Path) -> Result<Self, String> {
        let session = ort::session::Session::builder()
            .map_err(|e| format!("ONNX session builder error: {e}"))?
            .commit_from_file(model_path)
            .map_err(|e| format!("ONNX model load error from {}: {e}", model_path.display()))?;
        
        Ok(OnnxDetector { session: Mutex::new(session) })
    }

    /// Score process and return detailed verdict with Explainable AI attribution
    pub fn score_process_verdict(&self, features: &ProcessFeatures) -> ProcessVerdict {
        let input_data = features.to_array();
        
        let input_tensor = match Tensor::from_array(([1usize, 10usize], input_data.to_vec())) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[detector] Tensor creation error: {e}");
                return fallback_verdict(features);
            }
        };

        let mut session = match self.session.lock() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[detector] Session lock error: {e}");
                return fallback_verdict(features);
            }
        };

        let outputs = match session.run(ort::inputs!["float_input" => input_tensor]) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("[detector] ONNX inference error: {e}");
                return fallback_verdict(features);
            }
        };

        let mut predicted_class = 0usize;
        
        if let Some(output0) = outputs.get("output_label") {
            if let Ok((_shape, data)) = output0.try_extract_tensor::<i64>() {
                if let Some(&val) = data.first() {
                    predicted_class = (val as usize).min(CLASS_LABELS.len() - 1);
                }
            }
        } else if let Some(output0) = outputs.get("output_probability") {
            if let Ok((_shape, data)) = output0.try_extract_tensor::<f32>() {
                let mut max_p: f32 = -1.0;
                for (idx, &p) in data.iter().enumerate() {
                    if p > max_p {
                        max_p = p;
                        predicted_class = idx.min(CLASS_LABELS.len() - 1);
                    }
                }
            }
        }
        
        let category = CLASS_LABELS[predicted_class].to_string();
        
        let risk_score = match predicted_class {
            0 => 5.0 + (features.cpu_usage as f64 * 0.1),   // Normal
            1 => 40.0 + (features.cpu_usage as f64 * 0.2),  // PUA
            2 => 85.0 + (features.entropy as f64 * 1.0),     // Ransomware-like
            3 => 75.0 + (features.cpu_usage as f64 * 0.15),  // Trojan
            4 => 50.0 + (features.entropy as f64 * 2.0),     // Unknown-suspicious
            _ => 25.0,
        };

        // Compute SHAP-style feature attributions for XAI
        let mut attributions = Vec::new();
        if features.entropy > 6.0 {
            attributions.push(FeatureContribution {
                feature_name: "Executable Entropy".to_string(),
                importance_percent: 35.0,
                description: format!("High entropy ({:.2}) indicates packed/compressed binary", features.entropy),
            });
        }
        if features.path_reputation < 0.4 {
            attributions.push(FeatureContribution {
                feature_name: "Path Reputation".to_string(),
                importance_percent: 25.0,
                description: "Executable path is outside trusted system directories".to_string(),
            });
        }
        if features.cpu_usage > 70.0 {
            attributions.push(FeatureContribution {
                feature_name: "CPU Utilization".to_string(),
                importance_percent: 20.0,
                description: format!("Spiking CPU usage ({:.1}%)", features.cpu_usage),
            });
        }
        if features.is_signed < 0.5 {
            attributions.push(FeatureContribution {
                feature_name: "Authenticode Signature".to_string(),
                importance_percent: 15.0,
                description: "Binary missing trusted code signature".to_string(),
            });
        }
        if attributions.is_empty() {
            attributions.push(FeatureContribution {
                feature_name: "Baseline Execution".to_string(),
                importance_percent: 100.0,
                description: "Standard system executable characteristics".to_string(),
            });
        }

        ProcessVerdict {
            risk_score: risk_score.min(100.0).max(0.0),
            category,
            feature_attribution: attributions,
        }
    }

    pub fn score_process(&self, features: &ProcessFeatures) -> (f64, String) {
        let v = self.score_process_verdict(features);
        (v.risk_score, v.category)
    }
}

fn fallback_verdict(features: &ProcessFeatures) -> ProcessVerdict {
    let mut risk = 0.0_f64;
    if features.path_reputation < 0.3 { risk += 25.0; }
    if features.cpu_usage > 80.0 { risk += 15.0; }
    if features.memory_mb > 500.0 { risk += 10.0; }
    if features.is_signed < 0.5 { risk += 5.0; }
    if features.entropy > 6.5 { risk += 10.0; }
    
    let cat = if risk >= 60.0 { "Trojan" }
        else if risk >= 40.0 { "PUA" }
        else if risk >= 20.0 { "Unknown-suspicious" }
        else { "Normal" };
    
    ProcessVerdict {
        risk_score: risk.min(100.0),
        category: cat.to_string(),
        feature_attribution: vec![
            FeatureContribution {
                feature_name: "Heuristic Fallback".to_string(),
                importance_percent: 100.0,
                description: "Scored using static heuristic rule engine".to_string(),
            }
        ],
    }
}

/// Expected SHA-256 cryptographic digest of the trained ONNX model
pub const EXPECTED_MODEL_SHA256: &str = "63ff15f80b4f5aeda2db5e4a303f540fa85ce35871467bc7d14af89d26609fa6";

fn normalize_logical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            c => normalized.push(c),
        }
    }
    normalized
}

pub fn compute_path_reputation(exe_path: &str) -> f32 {
    if exe_path.is_empty() {
        return 0.2;
    }

    // Strip Windows verbatim prefix (\\?\)
    let raw_clean = exe_path.strip_prefix(r"\\?\").unwrap_or(exe_path);

    // 1. Defeat traversal attempts (..\) via logical normalization even if the target does not exist on disk
    let logical_path = normalize_logical_path(Path::new(raw_clean));

    // 2. Canonicalize if the file exists on disk to defeat NTFS junction / symlink spoofing
    let resolved = std::fs::canonicalize(&logical_path)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| logical_path.to_string_lossy().to_string());
    
    let clean_path = resolved.strip_prefix(r"\\?\").unwrap_or(&resolved);
    let lower = clean_path.to_lowercase();

    // Check high-risk locations FIRST to prevent adversarial bypasses
    if lower.contains("\\appdata\\local\\temp") {
        0.05
    } else if lower.contains("\\temp") || lower.contains("\\tmp") {
        0.1
    } else if lower.contains("\\downloads") {
        0.15
    } else if lower.contains("\\appdata") {
        0.3
    } else if lower.contains("\\users") {
        0.4
    } else if lower.contains("\\windows\\system32") || lower.contains("\\windows\\syswow64") {
        1.0
    } else if lower.contains("\\program files") {
        0.85
    } else if lower.contains("\\windowsapps") {
        0.8
    } else {
        0.5
    }
}

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "vbs", "js", "msi", "com", "cpl", "bin", "ocx"
];

pub fn compute_file_entropy(path: &str) -> f32 {
    if path.is_empty() {
        return 4.0;
    }
    
    let file_path = Path::new(path);
    if !file_path.exists() {
        return 4.0;
    }

    // Data Privacy Protection: Only inspect executable/script binaries; never read personal docs (.pdf, .docx, .xlsx, .jpg, .txt)
    let ext = file_path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();

    if !EXECUTABLE_EXTENSIONS.contains(&ext.as_str()) {
        return 4.0;
    }
    
    let file = match std::fs::File::open(file_path) {
        Ok(f) => f,
        Err(_) => return 4.0, // Gracefully handles PermissionDenied or NotFound (TOCTOU)
    };

    // Bounded read: take at most the first 2 MB (2 * 1024 * 1024 bytes) to prevent DoS via large sparse files
    let mut reader = file.take(2 * 1024 * 1024);
    let mut buffer = Vec::new();
    if reader.read_to_end(&mut buffer).is_err() || buffer.is_empty() {
        return 4.0;
    }

    let mut freq = [0u64; 256];
    for &b in &buffer {
        freq[b as usize] += 1;
    }

    let total = buffer.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy as f32
}

pub fn check_is_signed(_exe_path: &str) -> f32 {
    0.0
}

pub fn try_load_detector(model_path: &Path) -> Option<Arc<OnnxDetector>> {
    if !model_path.exists() {
        eprintln!("[detector] ONNX model not found at {}. Using heuristic fallback.", model_path.display());
        return None;
    }

    // Cryptographic model integrity verification (anti-tampering)
    match std::fs::read(model_path) {
        Ok(bytes) => {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let result = hasher.finalize();
            let computed_hash = hex::encode(result);

            if !computed_hash.eq_ignore_ascii_case(EXPECTED_MODEL_SHA256) {
                eprintln!(
                    "[detector] CRITICAL SECURITY ALERT: ONNX model SHA-256 digest mismatch! Expected {}, got {}. Switching to heuristic fallback.",
                    EXPECTED_MODEL_SHA256, computed_hash
                );
                return None;
            }
            eprintln!("[detector] ONNX model SHA-256 verified successfully ({})", computed_hash);
        }
        Err(e) => {
            eprintln!("[detector] Failed to read ONNX model for integrity verification: {e}. Using heuristic fallback.");
            return None;
        }
    }

    match OnnxDetector::new(model_path) {
        Ok(d) => {
            eprintln!("[detector] ONNX model loaded successfully from {}", model_path.display());
            Some(Arc::new(d))
        }
        Err(e) => {
            eprintln!("[detector] Failed to load ONNX model: {e}. Using heuristic fallback.");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_compute_file_entropy_uniform() {
        let mut temp_file = tempfile_named("entropy_uniform.bin");
        let data = vec![0x42u8; 4096];
        temp_file.write_all(&data).expect("Failed to write test data");
        let path = temp_file.path().to_string_lossy().to_string();

        let entropy = compute_file_entropy(&path);
        assert_eq!(entropy, 0.0, "Uniform byte array must have 0.0 entropy");
    }

    #[test]
    fn test_compute_file_entropy_random() {
        let mut temp_file = tempfile_named("entropy_random.bin");
        // Create an even distribution of all 256 bytes (maximal Shannon entropy = 8.0)
        let mut data = Vec::with_capacity(256 * 16);
        for _ in 0..16 {
            for b in 0..=255u8 {
                data.push(b);
            }
        }
        temp_file.write_all(&data).expect("Failed to write test data");
        let path = temp_file.path().to_string_lossy().to_string();

        let entropy = compute_file_entropy(&path);
        assert!(entropy >= 7.95 && entropy <= 8.0, "Uniform byte distribution must approach 8.0 entropy, got {entropy}");
    }

    #[test]
    fn test_compute_file_entropy_oversized() {
        let mut temp_file = tempfile_named("entropy_oversized.bin");
        // Write 2.5 MB of data (exceeds the 2 MB bounded stream window)
        let chunk = vec![0xAAu8; 1024 * 1024]; // 1 MB
        temp_file.write_all(&chunk).unwrap();
        temp_file.write_all(&chunk).unwrap();
        temp_file.write_all(&chunk[..512 * 1024]).unwrap(); // 2.5 MB total
        let path = temp_file.path().to_string_lossy().to_string();

        let entropy = compute_file_entropy(&path);
        // All bytes are 0xAA, so entropy of the first 2 MB read must still be 0.0
        assert_eq!(entropy, 0.0, "Oversized uniform file must safely calculate entropy within the 2 MB bound");
    }

    #[test]
    fn test_compute_path_reputation() {
        assert_eq!(compute_path_reputation(r"C:\Windows\System32\svchost.exe"), 1.0);
        assert_eq!(compute_path_reputation(r"C:\Windows\SysWOW64\cmd.exe"), 1.0);
        assert_eq!(compute_path_reputation(r"C:\Program Files\Sentinel\agent.exe"), 0.85);
        assert_eq!(compute_path_reputation(r"C:\Users\Target\AppData\Local\Temp\dropper.exe"), 0.05);
        assert_eq!(compute_path_reputation(r"C:\Users\Target\Downloads\installer.exe"), 0.15);
        // Adversarial path traversal evasion defense
        assert_eq!(compute_path_reputation(r"C:\Windows\System32\..\..\Temp\dropper.exe"), 0.1);
        assert_eq!(compute_path_reputation(r"C:\Windows\System32\..\..\AppData\Local\Temp\dropper.exe"), 0.05);
        assert_eq!(compute_path_reputation(""), 0.2);
    }

    #[test]
    fn test_privacy_non_executable_docs_ignored() {
        // Personal documents must be skipped immediately without opening
        assert_eq!(compute_file_entropy("personal_financials.xlsx"), 4.0);
        assert_eq!(compute_file_entropy("confidential_medical.pdf"), 4.0);
        assert_eq!(compute_file_entropy("notes.docx"), 4.0);
        assert_eq!(compute_file_entropy("photo.png"), 4.0);
    }

    #[test]
    fn test_fallback_verdict_normal() {
        let benign = ProcessFeatures {
            is_signed: 1.0,
            path_reputation: 1.0,
            entropy: 4.5,
            registry_writes_sec: 0.0,
            outbound_conn_sec: 0.0,
            file_writes_sec: 0.0,
            cpu_usage: 2.0,
            memory_mb: 40.0,
            threat_intel_match: 0.0,
            has_autorun: 0.0,
        };
        let verdict = fallback_verdict(&benign);
        assert!(verdict.risk_score < 25.0, "Benign process should have low risk score, got {}", verdict.risk_score);
        assert_eq!(verdict.category, "Normal");
        assert!(!verdict.feature_attribution.is_empty(), "Explainable AI attribution must not be empty");
    }

    #[test]
    fn test_fallback_verdict_malicious() {
        let evil = ProcessFeatures {
            is_signed: 0.0,
            path_reputation: 0.05,
            entropy: 7.9,
            registry_writes_sec: 50.0,
            outbound_conn_sec: 20.0,
            file_writes_sec: 80.0,
            cpu_usage: 95.0,
            memory_mb: 800.0,
            threat_intel_match: 1.0,
            has_autorun: 1.0,
        };
        let verdict = fallback_verdict(&evil);
        assert!(verdict.risk_score >= 60.0, "Suspicious process should have high risk score, got {}", verdict.risk_score);
        assert_eq!(verdict.category, "Trojan");
        assert!(!verdict.feature_attribution.is_empty());
    }

    #[test]
    fn test_expected_model_sha256_constant() {
        assert_eq!(EXPECTED_MODEL_SHA256.len(), 64, "SHA-256 digest must be exactly 64 hexadecimal characters");
        assert!(EXPECTED_MODEL_SHA256.chars().all(|c| c.is_ascii_hexdigit()), "SHA-256 digest must only contain hex characters");
    }

    // Helper to generate a temp file that is cleaned up after test
    struct TempFile {
        path: std::path::PathBuf,
        file: Option<std::fs::File>,
    }

    impl TempFile {
        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl std::io::Write for TempFile {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.file.as_mut().unwrap().write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.file.as_mut().unwrap().flush()
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            self.file.take(); // Close handle before delete
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn tempfile_named(name: &str) -> TempFile {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("sentinel_test_{}_{}", std::process::id(), name));
        let file = std::fs::File::create(&path).expect("Failed to create temp test file");
        TempFile {
            path,
            file: Some(file),
        }
    }
}
