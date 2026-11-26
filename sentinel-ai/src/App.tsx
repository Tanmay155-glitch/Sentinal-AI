import { Routes, Route } from "react-router-dom";
import Sidebar from "./components/Sidebar";
import Dashboard from "./pages/Dashboard";
import ProcessMonitor from "./pages/ProcessMonitor";
import NetworkMonitor from "./pages/NetworkMonitor";
import Devices from "./pages/Devices";
import Persistence from "./pages/Persistence";
import Alerts from "./pages/Alerts";
import Timeline from "./pages/Timeline";
import IncidentExport from "./pages/IncidentExport";
import ModelInfo from "./pages/ModelInfo";
import SettingsPage from "./pages/Settings";
import ErrorBoundary from "./components/ErrorBoundary";

export default function App() {
  return (
    <div className="app-layout">
      <Sidebar />
      <main className="main-content">
        <Routes>
          <Route path="/" element={<ErrorBoundary><Dashboard /></ErrorBoundary>} />
          <Route path="/processes" element={<ErrorBoundary><ProcessMonitor /></ErrorBoundary>} />
          <Route path="/network" element={<ErrorBoundary><NetworkMonitor /></ErrorBoundary>} />
          <Route path="/devices" element={<ErrorBoundary><Devices /></ErrorBoundary>} />
          <Route path="/persistence" element={<ErrorBoundary><Persistence /></ErrorBoundary>} />
          <Route path="/alerts" element={<ErrorBoundary><Alerts /></ErrorBoundary>} />
          <Route path="/timeline" element={<ErrorBoundary><Timeline /></ErrorBoundary>} />
          <Route path="/export" element={<ErrorBoundary><IncidentExport /></ErrorBoundary>} />
          <Route path="/model-info" element={<ErrorBoundary><ModelInfo /></ErrorBoundary>} />
          <Route path="/settings" element={<ErrorBoundary><SettingsPage /></ErrorBoundary>} />
          <Route path="*" element={
            <ErrorBoundary>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "center", height: "100%", flexDirection: "column", gap: 12 }}>
                <h2 style={{ fontSize: 28, fontWeight: 800, color: "#f8fafc" }}>404</h2>
                <p style={{ fontSize: 14, color: "#64748b" }}>Page not found</p>
                <a href="/" style={{ fontSize: 13, color: "#00f2fe", fontWeight: 600 }}>← Back to Dashboard</a>
              </div>
            </ErrorBoundary>
          } />
        </Routes>
      </main>
    </div>
  );
}
