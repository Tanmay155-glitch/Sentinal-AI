import { Component, ErrorInfo, ReactNode } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
  errorInfo: ErrorInfo | null;
}

export default class ErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false, error: null, errorInfo: null };
  }

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    this.setState({ errorInfo });
    console.error("[Sentinel AI] Uncaught UI error:", error, errorInfo);
  }

  handleReset = () => {
    this.setState({ hasError: false, error: null, errorInfo: null });
  };

  render() {
    if (this.state.hasError) {
      return (
        <div style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          height: "100%",
          padding: 40,
        }}>
          <div style={{
            background: "rgba(18, 26, 43, 0.85)",
            backdropFilter: "blur(16px)",
            border: "1px solid rgba(244, 63, 94, 0.3)",
            borderRadius: 16,
            padding: "36px 44px",
            maxWidth: 540,
            textAlign: "center",
            boxShadow: "0 20px 60px rgba(0, 0, 0, 0.5)",
          }}>
            <div style={{
              width: 56,
              height: 56,
              borderRadius: 14,
              background: "rgba(244, 63, 94, 0.14)",
              border: "1px solid rgba(244, 63, 94, 0.25)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              margin: "0 auto 20px",
            }}>
              <AlertTriangle size={28} style={{ color: "#f43f5e" }} />
            </div>
            <h3 style={{
              fontSize: 18,
              fontWeight: 800,
              color: "#f8fafc",
              marginBottom: 10,
              letterSpacing: -0.3,
            }}>
              Module Render Error
            </h3>
            <p style={{
              fontSize: 13,
              color: "#94a3b8",
              lineHeight: 1.7,
              marginBottom: 8,
            }}>
              A component in this module encountered an unexpected error and could not render.
              This may be caused by a Tauri IPC timeout, a missing data field, or a chart rendering failure.
            </p>
            {this.state.error && (
              <div style={{
                background: "rgba(244, 63, 94, 0.08)",
                border: "1px solid rgba(244, 63, 94, 0.15)",
                borderRadius: 10,
                padding: "10px 14px",
                marginTop: 12,
                marginBottom: 18,
                textAlign: "left",
                fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
                fontSize: 11,
                color: "#f43f5e",
                wordBreak: "break-all",
                maxHeight: 100,
                overflow: "auto",
              }}>
                {this.state.error.message}
              </div>
            )}
            <button
              onClick={this.handleReset}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 8,
                padding: "10px 24px",
                borderRadius: 12,
                fontSize: 13,
                fontWeight: 600,
                border: "none",
                cursor: "pointer",
                background: "linear-gradient(135deg, #00f2fe 0%, #4facfe 100%)",
                color: "#030712",
                boxShadow: "0 4px 14px rgba(0, 242, 254, 0.25)",
                fontFamily: "'Inter', sans-serif",
                transition: "all 150ms ease",
              }}
            >
              <RefreshCw size={14} /> Retry Module
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
