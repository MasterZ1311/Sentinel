import { Component, type ErrorInfo, type ReactNode } from "react";
import { RotateCcw, ShieldAlert } from "lucide-react";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    error: null,
  };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("Sentinel-PCC UI ErrorBoundary caught an unexpected error:", error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#0F1B2A] p-6 text-slate-100">
          <div className="w-full max-w-md rounded border border-red-500/45 bg-[#161E2D] p-6 shadow-xl">
            <div className="mb-3 flex items-center gap-2.5 text-red-400">
              <ShieldAlert className="h-5 w-5 shrink-0" aria-hidden="true" />
              <h1 className="text-base font-semibold text-slate-100">
                Sentinel-PCC Dashboard Error
              </h1>
            </div>
            <p className="mb-4 text-xs leading-relaxed text-slate-300">
              An unexpected error interrupted the dashboard view. Reload to reconnect to live monitoring.
            </p>
            {this.state.error?.message && (
              <pre className="mb-4 max-h-28 overflow-auto rounded border border-[#2A3441] bg-[#0F1B2A] p-2.5 font-mono text-[11px] text-red-300">
                {this.state.error.message}
              </pre>
            )}
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="inline-flex min-h-[44px] sm:min-h-[36px] w-full items-center justify-center gap-2 rounded bg-[#FF9900] px-4 text-xs font-bold text-[#0F141A] transition-colors duration-150 hover:bg-[#EC7211]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reload Dashboard</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

export default ErrorBoundary;
