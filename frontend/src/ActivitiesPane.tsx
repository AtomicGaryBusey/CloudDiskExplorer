import { Button, ProgressBar, Spinner, Tooltip } from "@fluentui/react-components";
import {
  CheckmarkCircle20Filled,
  ChevronDown20Regular,
  ChevronUp20Regular,
  Copy16Regular,
  Open16Regular,
  DismissCircle20Regular,
  ErrorCircle20Filled,
  Stop16Regular,
} from "@fluentui/react-icons";
import { api, type Job } from "./api";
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
            <div className="activity" role="listitem" key={job.id}>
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
                {job.kind === "analysis" && job.status === "done" && (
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
                        await navigator.clipboard.writeText(job.output!);
                        notify(`Copied ${job.output}`, "success");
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
    </section>
  );
}
