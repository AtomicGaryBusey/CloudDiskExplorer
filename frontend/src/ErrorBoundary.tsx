import { Component, type ReactNode } from "react";

/** A panel's own error, shown in its place, so one panel's fault does not unmount the whole app (the engineering
 *  review's D-804: an opened page blob's missing snapshot crashed the Azure panel, and with no boundary, the app). */
export class PanelBoundary extends Component<{ name: string; width?: number; children: ReactNode },
  { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error) {
    console.error(`${this.props.name} panel:`, error);
  }

  render() {
    if (this.state.error) {
      return (
        <div role="alert" className="tree-hint" style={{ width: this.props.width, padding: 12 }}>
          The {this.props.name} panel stopped on an error: {this.state.error.message}.{" "}
          <button onClick={() => this.setState({ error: null })}>Try again</button>
        </div>
      );
    }
    return this.props.children;
  }
}
