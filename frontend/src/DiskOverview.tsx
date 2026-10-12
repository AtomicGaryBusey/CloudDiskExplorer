import { Button, MessageBar, MessageBarBody, Spinner } from "@fluentui/react-components";
import { DatabaseSearch20Regular, Open16Regular } from "@fluentui/react-icons";
import type { Job } from "./api";
import type { DiskState } from "./ExplorerTree";
import { formatBytes, formatCount, fsLabel } from "./format";

interface Props {
  name: string;
  state: DiskState | undefined;
  jobs: Job[];
  onOpenVolume: (label: string) => void;
  onBuildIndex: (label: string) => void;
  onRetry: () => void;
}

export function DiskOverview({ name, state, jobs, onOpenVolume, onBuildIndex, onRetry }: Props) {
  if (state === undefined || state === "loading")
    return (
      <div className="empty-state">
        <Spinner label={`Opening ${name}…`} />
      </div>
    );
  if ("error" in state)
    return (
      <div className="disk-overview">
        <MessageBar intent="error">
          <MessageBarBody>{state.error}</MessageBarBody>
        </MessageBar>
        <p>
          If the SAS URL has expired, add the disk again under the same name with a new URL.{" "}
          <Button size="small" onClick={onRetry}>
            Retry
          </Button>
        </p>
      </div>
    );
  return (
    <div className="disk-overview">
      <h2>{state.name}</h2>
      <span className="mono" style={{ color: "var(--colorNeutralForeground3)" }}>
        {state.description}
      </span>
      <dl className="facts">
        <dt>Size</dt>
        <dd>
          {formatBytes(state.size)} ({formatCount(state.size)} bytes)
        </dd>
        <dt>Format</dt>
        <dd>{state.vhd ? `${state.vhd.type} VHD` : "raw image (no VHD footer)"}</dd>
        {state.written_bytes !== null && (
          <>
            <dt>Written</dt>
            <dd>
              {formatBytes(state.written_bytes)} ({((100 * state.written_bytes) / state.size).toFixed(1)}%) in{" "}
              {formatCount(state.page_ranges ?? 0)} page ranges; unwritten regions are never downloaded
            </dd>
          </>
        )}
      </dl>
      <table className="volumes-table" style={{ borderCollapse: "collapse", minWidth: 640 }}>
        <thead>
          <tr style={{ textAlign: "left", color: "var(--colorNeutralForeground2)" }}>
            <th style={{ padding: "4px 12px 4px 0" }}>Volume</th>
            <th style={{ padding: "4px 12px 4px 0" }}>Filesystem</th>
            <th style={{ padding: "4px 12px 4px 0", textAlign: "right" }}>Size</th>
            <th style={{ padding: "4px 12px 4px 0" }}>Description</th>
            <th style={{ padding: "4px 12px 4px 0" }}>Index</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {state.volumes.map((v) => {
            const job = jobs.find(
              (j) => j.kind === "index" && j.disk === name && j.volume === v.label && j.status === "running",
            );
            return (
              <tr key={v.label} style={{ borderTop: "1px solid var(--colorNeutralStroke2)" }}>
                <td style={{ padding: "6px 12px 6px 0" }} className="mono">
                  {v.label}
                </td>
                <td style={{ padding: "6px 12px 6px 0" }}>{fsLabel(v.fs_type)}</td>
                <td style={{ padding: "6px 12px 6px 0", textAlign: "right" }}>{formatBytes(v.size)}</td>
                <td style={{ padding: "6px 12px 6px 0" }}>{v.description}</td>
                <td style={{ padding: "6px 12px 6px 0" }}>
                  {job ? <Spinner size="extra-tiny" label="Indexing…" /> : v.indexed ? "Ready" : v.fs_type ? "Not built" : "—"}
                </td>
                <td style={{ padding: "6px 0", display: "flex", gap: 6 }}>
                  <Button size="small" icon={<Open16Regular />} disabled={!v.fs_type} onClick={() => onOpenVolume(v.label)}>
                    Open
                  </Button>
                  {v.fs_type && !v.indexed && !job && (
                    <Button
                      size="small"
                      appearance="primary"
                      icon={<DatabaseSearch20Regular />}
                      onClick={() => onBuildIndex(v.label)}
                    >
                      Build index
                    </Button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
