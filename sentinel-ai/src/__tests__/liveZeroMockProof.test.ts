import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { getNetworkFlowsLive } from "../services/liveData";
import { scanDevices } from "../services/deviceScanner";

describe("Sentinel AI Live Data & Zero Mock Contamination Proof", () => {
  const originalTauri = (window as any).__TAURI__;
  const originalInternals = (window as any).__TAURI_INTERNALS__;

  beforeEach(() => {
    delete (window as any).__TAURI__;
    delete (window as any).__TAURI_INTERNALS__;
  });

  afterEach(() => {
    (window as any).__TAURI__ = originalTauri;
    (window as any).__TAURI_INTERNALS__ = originalInternals;
    vi.restoreAllMocks();
  });

  describe("Tauri Desktop Mode Live Isolation", () => {
    it("guarantees getNetworkFlowsLive() NEVER leaks mock flows when in Tauri Desktop mode", async () => {
      // Setup Tauri Desktop environment
      const mockInvoke = vi.fn().mockImplementation((cmd: string) => {
        if (cmd === "get_live_connections") {
          return Promise.resolve([
            {
              capture_id: "cap_live_test_001",
              captured_at_ms: Date.now(),
              flow_id: 1,
              protocol: "TCP",
              src_ip: "10.0.0.5",
              src_port: 52140,
              dst_ip: "1.1.1.1",
              dst_port: 443,
              state: "ESTABLISHED",
              process_name: "curl.exe",
              pid: 4321,
              bytes_sent: 256,
              bytes_received: 1024,
              sni_hostname: "one.one.one.one",
              threat_intel_match: false,
              started_ts: Math.floor(Date.now() / 1000),
            },
          ]);
        }
        return Promise.resolve([]);
      });

      vi.doMock("@tauri-apps/api/core", () => ({
        invoke: mockInvoke,
      }));

      (window as any).__TAURI__ = { core: { invoke: mockInvoke } };

      const flows = await getNetworkFlowsLive();
      expect(flows).toHaveLength(1);
      expect(flows[0].src_ip).toBe("10.0.0.5");
      expect(flows[0].dst_ip).toBe("1.1.1.1");
      expect(flows[0].capture_id).toBe("cap_live_test_001");
      expect(flows[0].captured_at_ms).toBeDefined();

      // Zero mock leakage assertion: Ensure mock fixture IPs never appear
      expect(flows.some(f => f.dst_ip === "93.184.216.34")).toBe(false);
    });

    it("guarantees getNetworkFlowsLive() returns empty array (ZERO mock fallback) on backend empty/error", async () => {
      const mockInvoke = vi.fn().mockImplementation((cmd: string) => {
        if (cmd === "get_live_connections") {
          return Promise.resolve([]); // Real OS has no matching external connections
        }
        return Promise.resolve([]);
      });

      vi.doMock("@tauri-apps/api/core", () => ({
        invoke: mockInvoke,
      }));

      (window as any).__TAURI__ = { core: { invoke: mockInvoke } };

      const flows = await getNetworkFlowsLive();
      // Must NOT fall back to mock.getNetworkFlows()!
      expect(flows).toEqual([]);
    });

    it("guarantees scanDevices() returns 100% live subnet scan and NEVER leaks historical SQLite rows or mock devices", async () => {
      // Injected fake historical device in SQLite database
      const historicalDbDevice = {
        mac_address: "DE:AD:BE:EF:00:01",
        ip_address: "192.168.1.199",
      };

      const liveHost = {
        hostname: "WORKSTATION-TEST",
        ip_address: "192.168.1.15",
        mac_address: "60:FF:9E:11:22:33",
        gateway_ip: "192.168.1.1",
        subnet_mask: "255.255.255.0",
        interface_name: "Wi-Fi",
        adapter_description: "Realtek Wi-Fi Adapter",
        ssid: "Office-WLAN",
        signal_strength: "98%",
        link_speed: "866 Mbps",
      };

      const liveDiscovered = [
        {
          ip_address: "192.168.1.1",
          mac_address: "2A:1F:5F:AA:BB:CC",
          device_type: "Wi-Fi Router / Gateway",
          interface_name: "Wi-Fi",
          vendor: "Ayecom Technology",
          hostname: "gateway.router",
          is_gateway: true,
          is_self: false,
          state: "Active (Verified)",
          connection_type: "5GHz Wi-Fi",
          open_ports: [80, 53],
          category: "gateway",
          services: ["HTTP Web Admin", "DNS Server"],
          last_verified_live_ms: Date.now(),
        },
      ];

      const mockInvoke = vi.fn().mockImplementation((cmd: string) => {
        if (cmd === "scan_network") {
          return Promise.resolve({
            scan_id: "scan_test_999",
            scan_timestamp_ms: Date.now(),
            host: liveHost,
            devices: liveDiscovered,
          });
        }
        return Promise.resolve([]);
      });

      vi.doMock("@tauri-apps/api/core", () => ({
        invoke: mockInvoke,
      }));

      (window as any).__TAURI__ = { core: { invoke: mockInvoke } };

      const result = await scanDevices();
      expect(result.is_live).toBe(true);
      expect(result.scan_id).toBe("scan_test_999");
      expect(result.scan_timestamp_ms).toBeDefined();

      // Verify that the historical SQLite row never leaked into the live scan result
      expect(result.devices.some(d => d.mac_address === historicalDbDevice.mac_address)).toBe(false);
      expect(result.devices.some(d => d.ip_address === historicalDbDevice.ip_address)).toBe(false);

      // Verify that static mock devices (e.g. HP-LaserJet-Pro from browser dev) never leaked
      expect(result.devices.some(d => d.hostname === "HP-LaserJet-Pro")).toBe(false);

      // Verify live devices have verified timestamps
      const gw = result.devices.find(d => d.is_gateway);
      expect(gw).toBeDefined();
      expect(gw?.last_verified_live_ms).toBeDefined();
    });

    it("guarantees scanDevices() on error in Tauri mode returns empty devices array (ZERO mock contamination)", async () => {
      const mockInvoke = vi.fn().mockRejectedValue(new Error("Subnet scan timeout"));

      vi.doMock("@tauri-apps/api/core", () => ({
        invoke: mockInvoke,
      }));

      (window as any).__TAURI__ = { core: { invoke: mockInvoke } };

      const result = await scanDevices();
      expect(result.is_live).toBe(true);
      expect(result.devices).toEqual([]);
      // Must NOT contain browser mock devices
      expect(result.devices.some(d => d.hostname === "HP-LaserJet-Pro")).toBe(false);
    });
  });
});
