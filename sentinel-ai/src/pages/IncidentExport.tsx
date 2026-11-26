import { useState } from "react";
import { FileDown, Calendar, CheckCircle, AlertTriangle, Cpu, Network, Key, FileText, ShieldCheck, Hash, Server } from "lucide-react";
import { exportIncidentBundleLive } from "../services/liveData";
import { sanitizeFilename } from "../utils/sanitize";

interface IntegritySignature {
  sha256_hash: string;
  signed_at: number;
  host_identifier: string;
  algorithm: string;
}

export default function IncidentExport() {
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [customFilename, setCustomFilename] = useState(`sentinel-incident-bundle-${new Date().toISOString().slice(0, 10)}.json`);
  const [anonymizePii, setAnonymizePii] = useState(false);
  const [exported, setExported] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [lastSignature, setLastSignature] = useState<IntegritySignature | null>(null);

  const handleExport = async () => {
    setExporting(true);
    try {
      const fromTs = dateFrom ? Math.floor(new Date(dateFrom).getTime() / 1000) : 0;
      const toTs = dateTo ? Math.floor(new Date(dateTo).getTime() / 1000) : Math.floor(Date.now() / 1000);

      const bundle = await exportIncidentBundleLive(fromTs, toTs);

      if (bundle?.integrity_signature) {
        setLastSignature(bundle.integrity_signature);
      }

      // Sanitize export filename to prevent path traversal or filesystem exploits
      const safeFilename = sanitizeFilename(customFilename);

      // Apply PII anonymization if requested by user for privacy compliance
      const payload = anonymizePii ? {
        ...bundle,
        integrity_signature: {
          ...bundle.integrity_signature,
          host_identifier: "ENDPOINT_ANONYMIZED",
        },
        processes: (bundle.processes || []).map((p: any) => ({
          ...p,
          image_path: p.image_path ? p.image_path.replace(/C:\\Users\\[^\\]+/gi, "C:\\Users\\USER_ANONYMIZED") : p.image_path,
        })),
        network_flows: (bundle.network_flows || []).map((f: any) => ({
          ...f,
          src_ip: f.src_ip.replace(/\.\d+$/g, ".xxx"),
          dst_ip: f.dst_ip.replace(/\.\d+$/g, ".xxx"),
        })),
      } : bundle;

      // Trigger browser download of the JSON bundle
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = safeFilename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      setExported(true);
      setTimeout(() => setExported(false), 5000);
    } catch (e) {
      console.error("Export error:", e);
    } finally {
      setExporting(false);
    }
  };

  const sections = [
    { icon: Cpu, label: "Process Tree", desc: "Active and historical process records from SQLite" },
    { icon: Network, label: "Network Flows", desc: "Flow metadata (protocol, IP, port, timestamps)" },
    { icon: Key, label: "Registry Events", desc: "Persistence-related key changes" },
    { icon: FileText, label: "File Events", desc: "Watched folder activity" },
    { icon: AlertTriangle, label: "Alerts & Responses", desc: "Detection engine outputs & containment actions" },
  ];

  return (
    <>
      <div className="page-header">
        <div>
          <h2>Incident Export</h2>
          <div className="page-header-sub">
            Export structured incident bundle per NIST SP 800-61 Rev. 2 lifecycle with tamper-evident cryptographic signing
          </div>
        </div>
      </div>
      <div className="page-body">
        <div className="card" style={{ maxWidth: 720 }}>
          <div className="card-header">
            <span className="card-title"><FileDown size={14} /> Export Configuration</span>
          </div>

          {/* Date range */}
          <div style={{ display: "flex", gap: 16, marginBottom: 16 }}>
            <div style={{ flex: 1 }}>
              <label style={{ fontSize: 12, color: "var(--text-muted)", display: "block", marginBottom: 6 }}>From</label>
              <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 14px", borderRadius: "var(--radius-sm)", border: "1px solid var(--border-default)", background: "var(--bg-tertiary)" }}>
                <Calendar size={14} style={{ color: "var(--text-muted)" }} />
                <input
                  type="datetime-local"
                  value={dateFrom}
                  onChange={e => setDateFrom(e.target.value)}
                  style={{ background: "none", border: "none", color: "var(--text-primary)", fontFamily: "var(--font-sans)", fontSize: 13, outline: "none", flex: 1 }}
                />
              </div>
            </div>
            <div style={{ flex: 1 }}>
              <label style={{ fontSize: 12, color: "var(--text-muted)", display: "block", marginBottom: 6 }}>To</label>
              <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 14px", borderRadius: "var(--radius-sm)", border: "1px solid var(--border-default)", background: "var(--bg-tertiary)" }}>
                <Calendar size={14} style={{ color: "var(--text-muted)" }} />
                <input
                  type="datetime-local"
                  value={dateTo}
                  onChange={e => setDateTo(e.target.value)}
                  style={{ background: "none", border: "none", color: "var(--text-primary)", fontFamily: "var(--font-sans)", fontSize: 13, outline: "none", flex: 1 }}
                />
              </div>
            </div>
          </div>

          {/* Target Filename with Traversal Protection */}
          <div style={{ marginBottom: 20 }}>
            <label style={{ fontSize: 12, color: "var(--text-muted)", display: "block", marginBottom: 6 }}>
              Target Filename (Path Traversal Protected)
            </label>
            <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 14px", borderRadius: "var(--radius-sm)", border: "1px solid var(--border-default)", background: "var(--bg-tertiary)" }}>
              <FileText size={14} style={{ color: "var(--text-muted)" }} />
              <input
                type="text"
                value={customFilename}
                onChange={e => setCustomFilename(e.target.value)}
                placeholder="sentinel_incident_bundle.json"
                style={{ background: "none", border: "none", color: "var(--text-primary)", fontFamily: "var(--font-mono)", fontSize: 12, outline: "none", flex: 1 }}
              />
            </div>
          </div>

          {/* Privacy & PII Scrubbing Option */}
          <div style={{ marginBottom: 20, padding: "10px 14px", background: "rgba(255, 255, 255, 0.03)", borderRadius: "var(--radius-sm)", border: "1px solid var(--border-default)", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <div>
              <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text-primary)" }}>Anonymize Sensitive PII</div>
              <div style={{ fontSize: 11, color: "var(--text-muted)" }}>Mask username paths and IP host octets for legal/compliance export</div>
            </div>
            <div
              className={`toggle ${anonymizePii ? "on" : ""}`}
              onClick={() => setAnonymizePii(!anonymizePii)}
              style={{ cursor: "pointer" }}
            />
          </div>

          {/* Preview */}
          <div style={{ fontSize: 11, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: 1, marginBottom: 12 }}>
            Export Bundle Content
          </div>
          {sections.map((s, i) => (
            <div key={i} style={{ display: "flex", alignItems: "center", gap: 14, padding: "10px 0", borderBottom: "1px solid var(--border-default)" }}>
              <div className="stat-icon cyan" style={{ width: 30, height: 30 }}>
                <s.icon size={14} />
              </div>
              <div style={{ flex: 1 }}>
                <div style={{ fontWeight: 500, fontSize: 13 }}>{s.label}</div>
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{s.desc}</div>
              </div>
            </div>
          ))}

          {/* Cryptographic Signing Manifest Card */}
          {lastSignature && (
            <div style={{
              marginTop: 20,
              padding: "16px 18px",
              background: "rgba(16, 185, 129, 0.07)",
              border: "1px solid rgba(16, 185, 129, 0.25)",
              borderRadius: "var(--radius-md)",
            }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, color: "#10b981", fontWeight: 700, fontSize: 13, marginBottom: 10 }}>
                <ShieldCheck size={16} /> Tamper-Evident SHA-256 Manifest Attached
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "100px 1fr", gap: 6, fontSize: 11, fontFamily: "var(--font-mono)" }}>
                <span style={{ color: "var(--text-muted)" }}><Hash size={11} style={{ display: "inline", verticalAlign: "middle" }} /> Hash:</span>
                <span style={{ color: "#34d399", wordBreak: "break-all" }}>{lastSignature.sha256_hash}</span>
                <span style={{ color: "var(--text-muted)" }}><Server size={11} style={{ display: "inline", verticalAlign: "middle" }} /> Host:</span>
                <span style={{ color: "var(--text-primary)" }}>{lastSignature.host_identifier}</span>
                <span style={{ color: "var(--text-muted)" }}>Algorithm:</span>
                <span style={{ color: "var(--text-primary)" }}>{lastSignature.algorithm}</span>
              </div>
            </div>
          )}

          {/* NIST lifecycle note */}
          <div style={{ marginTop: 20, background: "var(--accent-blue-dim)", border: "1px solid rgba(59,130,246,0.12)", borderRadius: "var(--radius-md)", padding: "12px 16px", fontSize: 12, color: "var(--accent-blue)" }}>
            Export is organized per NIST SP 800-61 Rev. 2: Detection &amp; Analysis data first, then Containment/Response actions taken.
          </div>

          <button
            className="btn btn-primary"
            style={{ width: "100%", marginTop: 20, justifyContent: "center", padding: "12px" }}
            onClick={handleExport}
            disabled={exporting}
          >
            {exported ? (
              <><CheckCircle size={16} /> Incident Bundle Exported (Signed JSON)!</>
            ) : (
              <><FileDown size={16} /> {exporting ? "Generating Bundle..." : "Export Signed Incident Bundle (JSON)"}</>
            )}
          </button>
        </div>
      </div>
    </>
  );
}
