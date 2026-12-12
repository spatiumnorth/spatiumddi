import { Component, type ErrorInfo, type ReactNode } from "react";

type FallbackRender = (reset: () => void) => ReactNode;

interface Props {
  children: ReactNode;
  fallback?: ReactNode | FallbackRender;
  onError?: (error: Error, info: ErrorInfo) => void;
  /** When any entry changes while the fallback is showing, the boundary
   *  clears itself and renders `children` again (#5352). Without it a
   *  tripped boundary stays tripped for the life of the page, even after
   *  the data that broke the render has been replaced. */
  resetKeys?: readonly unknown[];
}

interface State {
  hasError: boolean;
}

/**
 * React error boundary. Catches render-time errors in descendants and renders
 * a fallback UI instead of unmounting the whole tree.
 *
 * `fallback` may be a static React node or a render prop that receives a
 * `reset` function so the UI can offer a retry button.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    this.props.onError?.(error, info);
    // Browser-side log only. The backend has structured JSON logging; there is
    // no frontend telemetry pipeline yet, so console.error is the safest sink.
    console.error("ErrorBoundary caught error:", error, info.componentStack);
  }

  componentDidUpdate(prev: Props) {
    if (!this.state.hasError) return;
    const a = prev.resetKeys ?? [];
    const b = this.props.resetKeys ?? [];
    if (a.length !== b.length || a.some((k, i) => !Object.is(k, b[i]))) {
      this.reset();
    }
  }

  reset = () => {
    this.setState({ hasError: false });
  };

  render() {
    if (this.state.hasError) {
      if (typeof this.props.fallback === "function") {
        return this.props.fallback(this.reset);
      }
      return this.props.fallback ?? null;
    }
    return this.props.children;
  }
}
