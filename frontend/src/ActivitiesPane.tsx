import { Button, MenuDivider, MenuItem, ProgressBar, Spinner, Tooltip } from "@fluentui/react-components";
import { useState } from "react";
import {
  Save16Regular,
  CheckmarkCircle20Filled,
  ChevronDown20Regular,
  ChevronUp20Regular,
  Copy16Regular,
  Open16Regular,
  DismissCircle20Regular,
  ErrorCircle20Filled,
  Stop16Regular,
} from "@fluentui/react-icons";
import { api, hasResults, saveResult, type Job } from "./api";
import { ContextMenuAt, isMenuShortcut, menuPoint, pointUnder, type MenuPoint } from "./ContextMenu";
import { FORMAT_LABELS } from "./ResultsView";
import { printable } from "./format";

interface Props {
  jobs: Job[];
  open: boolean;
  height: number;
  onToggle: () => void;
  onChanged: () => void;
  onOpenResults: (job: Job) => void;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
}

function StatusIcon({ job }: { job: Job }) {
  switch (job.status) {
    case "running":
      return <Spinner size="extra-tiny" aria-label="Running" />;
    case "done":
      return <CheckmarkCircle20Filled className="status-ok" aria-label="Completed" />;
    case "error":
      return <ErrorCircle20Filled className="status-error" aria-label="Failed" />;
    default:
      return <DismissCircle20Regular className="status-cancelled" aria-label="Cancelled" />;
  }
}

function elapsed(job: Job): string {
  const seconds = Math.max(0, (job.finished ?? Date.now() / 1000) - job.started);
  return seconds < 60 ? `${seconds.toFixed(0)} s` : `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`;
}

export function ActivitiesPane({ jobs, open, height, onToggle, onChanged, onOpenResults, notify }: Props) {
  const running = jobs.filter((j) => j.status === "running").length;
  // The right-click menu on a job: which one, and where it opened.
  const [menu, setMenu] = useState<{ job: Job; at: MenuPoint } | null>(null);
  const copy = async (text: string, what: string) => {
    try {
      await navigator.clipboard.writeText(text);
      notify(`Copied ${what}`, "success");
    } catch {
      notify("Could not access the clipboard", "error");
    }
  };
  const ordered = [...jobs].sort((a, b) => b.started - a.started);
  return (
    <section className="activities" style={{ height: open ? height : 32 }} aria-label="Activities">
      <div className="pane-header">
        Activities
        {running > 0 && <span style={{ textTransform: "none", fontWeight: 400 }}>&nbsp;({running} running)</span>}
        <span className="spacer" />
        {open && (
          <Button
            size="small"
            appearance="subtle"
            disabled={!jobs.some((j) => j.status !== "running")}
            onClick={async () => {
              await api.clearJobs();
              onChanged();
            }}
          >
            Clear completed
          </Button>
        )}
        <Tooltip content={open ? "Collapse activities" : "Expand activities"} relationship="label">
          <Button
            size="small"
            appearance="subtle"
            className="activities-toggle"
            icon={open ? <ChevronDown20Regular /> : <ChevronUp20Regular />}
            onClick={onToggle}
          />
        </Tooltip>
      </div>
      {open && (
        <div className="list" role="list">
          {ordered.length === 0 && (
            <div className="grid-empty">No activities. Index builds, exports and analyses appear here.</div>
          )}
          {ordered.map((job) => (
            <div
              className="activity"
              role="listitem"
              key={job.id}
              tabIndex={0}
              onContextMenu={(e) => setMenu({ job, at: menuPoint(e) })}
              onKeyDown={(e) => {
                const at = isMenuShortcut(e) ? pointUnder(e.currentTarget) : null;
                if (at) {
                  e.preventDefault();
                  setMenu({ job, at });
                }
              }}
            >
              <StatusIcon job={job} />
              <span className="title" title={printable(job.title)}>
                {printable(job.title)}
              </span>
              <div className="actions">
                <span>{elapsed(job)}</span>
                {job.status === "running" && job.cancellable && (
                  <Tooltip content="Cancel" relationship="label">
                    <Button
                      size="small"
                      appearance="subtle"
                      icon={<Stop16Regular />}
                      onClick={async () => {
                        await api.cancelJob(job.id);
                        onChanged();
                      }}
                    />
                  </Tooltip>
                )}
                {hasResults(job) && (
                  <Button size="small" appearance="subtle" icon={<Open16Regular />} onClick={() => onOpenResults(job)}>
                    Open results
                  </Button>
                )}
                {job.output && (
                  <Tooltip content="Copy output folder path" relationship="label">
                    <Button
                      size="small"
                      appearance="subtle"
                      icon={<Copy16Regular />}
                      onClick={async () => {
                        await navigator.clipboard.writeText(printable(job.output!));   // escaped, as shown
                        notify(`Copied ${printable(job.output!)}`, "success");
                      }}
                    />
                  </Tooltip>
                )}
              </div>
              {job.status === "running" && (
                <ProgressBar className="bar" value={job.progress ?? undefined} aria-label={`${job.title} progress`} />
              )}
              <span className="message" title={printable(job.message)}>
                {printable(job.message)}
                {job.errors && job.errors.length > 0 && ` (${job.errors.length} error(s))`}
              </span>
            </div>
          ))}
        </div>
      )}
      <ContextMenuAt at={menu?.at ?? null} onClose={() => setMenu(null)} label="Activity actions">
        {menu && (
          <>
            {hasResults(menu.job) && (
              <MenuItem icon={<Open16Regular />} onClick={() => onOpenResults(menu.job)}>
                Open results
              </MenuItem>
            )}
            {(menu.job.status === "done" || hasResults(menu.job)) &&
              (menu.job.result?.formats ?? []).map((f) => (
                <MenuItem
                  key={f}
                  icon={<Save16Regular />}
                  onClick={() =>
                    saveResult(menu.job.id, f).then(
                      () => notify(`Saving results as ${FORMAT_LABELS[f]}`, "info"),
                      (e) => notify(`Save failed: ${e instanceof Error ? e.message : e}`, "error"),
                    )
                  }
                >
                  Save as {FORMAT_LABELS[f]}
                </MenuItem>
              ))}
            {menu.job.status === "running" && menu.job.cancellable && (
              <MenuItem
                icon={<Stop16Regular />}
                onClick={async () => {
                  await api.cancelJob(menu.job.id);
                  onChanged();
                }}
              >
                Cancel
              </MenuItem>
            )}
            {menu.job.output && (
              <MenuItem icon={<Copy16Regular />} onClick={() => copy(printable(menu.job.output!), printable(menu.job.output!))}>
                Copy output folder path
              </MenuItem>
            )}
            <MenuDivider />
            {/* Escaped as shown (names from the evidence can hold control characters), as Copy path does. */}
            <MenuItem
              icon={<Copy16Regular />}
              onClick={() => copy(`${printable(menu.job.title)}\n${printable(menu.job.message)}`, "the message")}
            >
              Copy message
            </MenuItem>
          </>
        )}
      </ContextMenuAt>
    </section>
  );
}
