import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  isTauri,
  isLiveMode,
  getSystemStatsLive,
  getProcessesLive,
  getAlertsLive,
  getTimelineLive,
  getNetworkFlowsLive,
  exportIncidentBundleLive,
  getSettingLive,
  updateSettingLive,
} from "../services/liveData";

describe("Sentinel AI Dual-Mode Bridge (liveData.ts)", () => {
  const originalTauri = (window as any).__TAURI__;
  const originalInternals = (window as any).__TAURI_INTERNALS__;

  beforeEach(() => {
    // Ensure clean Browser Mode by default
    delete (window as any).__TAURI__;
    delete (window as any).__TAURI_INTERNALS__;
  });

  afterEach(() => {
    (window as any).__TAURI__ = originalTauri;
    (window as any).__TAURI_INTERNALS__ = originalInternals;
    vi.restoreAllMocks();
  });

  describe("Browser / Simulation Mode (window.__TAURI__ is undefined)", () => {
    it("isTauri() and isLiveMode() return false", () => {
      expect(isTauri()).toBe(false);
      expect(isLiveMode()).toBe(false);
    });

    it("getSystemStatsLive() returns valid deterministic system metrics", async () => {
      const stats = await getSystemStatsLive();
      expect(stats).toBeDefined();
      expect(typeof stats.cpu_usage).toBe("number");
      expect(stats.cpu_usage).toBeGreaterThanOrEqual(0);
      expect(stats.cpu_usage).toBeLessThanOrEqual(100);
      expect(stats.memory_used_mb).toBeGreaterThan(0);
      expect(stats.total_processes).toBeGreaterThan(0);
      expect(stats.uptime_seconds).toBeGreaterThan(0);
    });

    it("getProcessesLive() returns deterministic process list with ONNX features", async () => {
      const procs = await getProcessesLive();
      expect(Array.isArray(procs)).toBe(true);
      expect(procs.length).toBeGreaterThan(0);

      const first = procs[0];
      expect(first).toHaveProperty("pid");
      expect(first).toHaveProperty("name");
      expect(first).toHaveProperty("cpu_usage");
      expect(first).toHaveProperty("memory_mb");
      expect(first).toHaveProperty("risk_score");
      expect(first.risk_score).toBeGreaterThanOrEqual(0);
      expect(first.risk_score).toBeLessThanOrEqual(100);
      expect(first).toHaveProperty("category");
    });

    it("getAlertsLive() returns alert records with Explainable AI attribution", async () => {
      const alerts = await getAlertsLive();
      expect(Array.isArray(alerts)).toBe(true);
      expect(alerts.length).toBeGreaterThan(0);

      const alert = alerts[0];
      expect(alert).toHaveProperty("alert_id");
      expect(alert).toHaveProperty("source_name");
      expect(alert).toHaveProperty("risk_score");
      expect(alert).toHaveProperty("explanation");
      expect(Array.isArray(alert.explanation)).toBe(true);
    });

    it("getTimelineLive() returns timeline history", async () => {
      const events = await getTimelineLive();
      expect(Array.isArray(events)).toBe(true);
      expect(events.length).toBeGreaterThan(0);
      expect(events[0]).toHaveProperty("timeline_id");
      expect(events[0]).toHaveProperty("event_category");
      expect(events[0]).toHaveProperty("summary_text");
    });

    it("getNetworkFlowsLive() returns network connection tracking data", async () => {
      const flows = await getNetworkFlowsLive();
      expect(Array.isArray(flows)).toBe(true);
      expect(flows.length).toBeGreaterThan(0);
      expect(flows[0]).toHaveProperty("src_ip");
      expect(flows[0]).toHaveProperty("dst_ip");
      expect(flows[0]).toHaveProperty("protocol");
    });

    it("exportIncidentBundleLive() returns NIST SP 800-61 bundle with tamper-evident manifest", async () => {
      const bundle = await exportIncidentBundleLive(1000, 2000);
      expect(bundle).toBeDefined();
      expect(bundle.nist_framework).toBe("NIST SP 800-61 Rev. 2");
      expect(bundle.schema_version).toBe("1.0.0");
      expect(bundle.summary).toBeDefined();
      expect(bundle.integrity_signature).toBeDefined();
      expect(bundle.integrity_signature.sha256_hash).toHaveLength(64);
      expect(bundle.integrity_signature.algorithm).toBe("SHA-256/NIST-SP800-61");
    });
  });

  describe("Desktop / Native Tauri Mode (window.__TAURI__ is defined)", () => {
    it("isTauri() and isLiveMode() return true", () => {
      (window as any).__TAURI__ = {};
      expect(isTauri()).toBe(true);
      expect(isLiveMode()).toBe(true);
    });

    it("dispatches IPC calls with expected command signatures", async () => {
      const mockInvoke = vi.fn().mockImplementation((cmd: string, _args?: any) => {
        if (cmd === "get_system_stats") {
          return Promise.resolve({
            cpu_usage: 12.5,
            memory_mb: 4096,
            memory_total_mb: 16384,
            disk_read_bytes: 1000,
            disk_written_bytes: 2000,
            process_count: 145,
            uptime_seconds: 7200,
          });
        }
        if (cmd === "get_setting") {
          return Promise.resolve("65");
        }
        if (cmd === "update_setting") {
          return Promise.resolve();
        }
        return Promise.resolve([]);
      });

      // Mock dynamic @tauri-apps/api/core module import
      vi.doMock("@tauri-apps/api/core", () => ({
        invoke: mockInvoke,
      }));

      (window as any).__TAURI__ = { core: { invoke: mockInvoke } };

      const stats = await getSystemStatsLive();
      expect(stats.cpu_usage).toBe(12.5);
      expect(mockInvoke).toHaveBeenCalledWith("get_system_stats", undefined);

      const setting = await getSettingLive("alert_threshold");
      expect(setting).toBe("65");
      expect(mockInvoke).toHaveBeenCalledWith("get_setting", { key: "alert_threshold" });

      await updateSettingLive("alert_threshold", "75");
      expect(mockInvoke).toHaveBeenCalledWith("update_setting", { key: "alert_threshold", value: "75" });
    });
  });
});
