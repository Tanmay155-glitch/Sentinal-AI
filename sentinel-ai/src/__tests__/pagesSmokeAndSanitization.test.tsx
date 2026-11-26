import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// Page imports
import Dashboard from "../pages/Dashboard";
import ProcessMonitor from "../pages/ProcessMonitor";
import NetworkMonitor from "../pages/NetworkMonitor";
import Devices from "../pages/Devices";
import Persistence from "../pages/Persistence";
import Alerts from "../pages/Alerts";
import Timeline from "../pages/Timeline";
import IncidentExport from "../pages/IncidentExport";
import ModelInfo from "../pages/ModelInfo";
import Settings from "../pages/Settings";

// Component imports
import MitreHeatmap from "../components/MitreHeatmap";
import ErrorBoundary from "../components/ErrorBoundary";

// Sanitization utility import
import { sanitizeText, sanitizeFilename } from "../utils/sanitize";

describe("Frontend Page Smoke Tests (10 Pages + Components)", () => {
  it("renders Dashboard without crashing", async () => {
    const { container } = render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(await screen.findByText(/Security Dashboard/i)).toBeDefined();
  });

  it("renders ProcessMonitor without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <ProcessMonitor />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getByText(/Process Monitor/i)).toBeDefined();
  });

  it("renders NetworkMonitor without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <NetworkMonitor />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getByText(/Network Flow Monitor/i)).toBeDefined();
  });

  it("renders Devices without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <Devices />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getAllByText(/Network Topology/i).length).toBeGreaterThan(0);
  });

  it("renders Persistence without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <Persistence />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getByText(/Persistence Mechanisms/i)).toBeDefined();
  });

  it("renders Alerts without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <Alerts />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getByText(/Alerts & Triage/i)).toBeDefined();
  });

  it("renders Timeline without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <Timeline />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getByText(/Attack Timeline/i)).toBeDefined();
  });

  it("renders IncidentExport without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <IncidentExport />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getByText(/Incident Export/i)).toBeDefined();
  });

  it("renders ModelInfo without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <ModelInfo />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getByText(/ML Engine/i)).toBeDefined();
  });

  it("renders Settings without crashing", () => {
    const { container } = render(
      <MemoryRouter>
        <Settings />
      </MemoryRouter>
    );
    expect(container).toBeDefined();
    expect(screen.getAllByText(/Detection Sensitivity/i).length).toBeGreaterThan(0);
  });

  it("renders MitreHeatmap without crashing", () => {
    const { container } = render(<MitreHeatmap />);
    expect(container).toBeDefined();
    expect(screen.getByText(/MITRE ATT&CK/i)).toBeDefined();
  });

  it("ErrorBoundary gracefully renders fallback card on child exception", () => {
    const ProblemChild = () => {
      throw new Error("Simulated chart render exception");
    };

    // Suppress console.error in test output for intentional throw
    const originalConsoleError = console.error;
    console.error = () => {};

    const { container } = render(
      <ErrorBoundary>
        <ProblemChild />
      </ErrorBoundary>
    );

    console.error = originalConsoleError;
    expect(container).toBeDefined();
    expect(screen.getByText(/Module Render Error/i)).toBeDefined();
    expect(screen.getByText(/Simulated chart render exception/i)).toBeDefined();
  });
});

describe("Frontend Sanitization & Anti-XSS Verification", () => {
  it("sanitizeText strips ANSI escape sequences", () => {
    const ansiString = "\u001b[31;1mCRITICAL THREAT\u001b[0m: Trojan Detected";
    const cleaned = sanitizeText(ansiString);
    expect(cleaned).toBe("CRITICAL THREAT: Trojan Detected");
    expect(cleaned).not.toContain("\u001b");
  });

  it("sanitizeText strips null bytes and control characters", () => {
    const dirty = "calc.exe\0.vbs\x07\x08";
    const cleaned = sanitizeText(dirty);
    expect(cleaned).toBe("calc.exe.vbs");
    expect(cleaned).not.toContain("\0");
  });

  it("sanitizeText truncates oversized inputs to prevent layout bombing", () => {
    const giant = "A".repeat(500);
    const cleaned = sanitizeText(giant, 64);
    expect(cleaned.length).toBe(67); // 64 chars + "..."
    expect(cleaned.endsWith("...")).toBe(true);
  });

  it("sanitizeText handles null and undefined safely", () => {
    expect(sanitizeText(null)).toBe("");
    expect(sanitizeText(undefined)).toBe("");
  });

  it("sanitizeFilename defeats path traversal tokens", () => {
    expect(sanitizeFilename("../../etc/passwd")).toBe("____etc_passwd.json");
    expect(sanitizeFilename("..\\..\\windows\\system32\\cmd.exe")).toBe("____windows_system32_cmd.exe.json");
    expect(sanitizeFilename("report")).toBe("report.json");
    expect(sanitizeFilename("bundle.json")).toBe("bundle.json");
    expect(sanitizeFilename("")).toBe("sentinel_incident_export.json");
    expect(sanitizeFilename("..")).toBe("sentinel_incident_export.json");
  });

  it("escapes injected HTML tags in rendered output", () => {
    const injectedName = "<script>alert('XSS')</script>";
    const sanitized = sanitizeText(injectedName);

    const { container } = render(
      <div>
        <span data-testid="proc-name">{sanitized}</span>
      </div>
    );

    const elem = screen.getByTestId("proc-name");
    // Injected script tag must be neutralized, without creating script element in DOM
    expect(elem.textContent).not.toContain("<script>");
    expect(container.querySelector("script")).toBeNull();
  });
});
