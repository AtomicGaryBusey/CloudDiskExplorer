// A tab showing an analysis job's results: the summary the CLI prints besides its rows, a paged table,
// and Save as buttons for the CLI's own output formats.
import { useCallback, useEffect, useState } from "react";
import { Button, MessageBar, MessageBarBody, Spinner, Toolbar, ToolbarButton, ToolbarDivider } from "@fluentui/react-components";
import { ArrowClockwise20Regular, ChevronLeft20Regular, ChevronRight20Regular, Save20Regular } from "@fluentui/react-icons";
import { api, hasResults, saveResult, type Job, type ResultFormat, type ResultPage } from "./api";
import { ANALYSIS_TITLES } from "./AnalysisDialogs";
import { CarvedViewer } from "./FileViewer";
import { formatCount, printable } from "./format";
import { PathText } from "./PathText";
import { readAs } from "./text";

export interface ResultsTabState {
  id: string;
  kind: "results";
  jobId: string;
  /** The disk the analysis ran on (for closing tabs when a disk is removed). */
  disk: string;
  title: string;
}

const PAGE = 500;

export const FORMAT_LABELS: Record<ResultFormat, string> = {
  csv: "CSV",
  json: "JSON",
  bodyfile: "bodyfile",
  txt: "text",
};

function cell(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (Array.isArray(value)) return value.map(cell).join(", ");
  // Coverage and counts read as the CLI prints them: "key value; key value".
  if (typeof value === "object")
    return Object.entries(value as Record<string, unknown>)
      .map(([k, v]) => `${printable(k)} ${typeof v === "object" && v !== null ? JSON.stringify(v) : cell(v)}`)
      .join("; ");
  if (typeof value === "boolean") return value ? "yes" : "no";
  return printable(String(value));
}

export function ResultsView({
  tab,
  job,
  notify,
}: {
  tab: ResultsTabState;
  job: Job | undefined;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
}) {
  const [page, setPage] = useState<ResultPage | null>(null);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [viewing, setViewing] = useState<{ row: number; name: string } | null>(null);      // a carved picture

  const load = useCallback(
    async (at: number) => {
      setLoading(true);
      try {
        setPage(await api.result(tab.jobId, at, PAGE));
        setOffset(at);
        setError(null);
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setLoading(false);
      }
    },
    [tab.jobId],
  );

  const closeViewer = useCallback(() => setViewing(null), []);
  const ready = !!job && hasResults(job);       // a cancelled analysis's partial rows too (D-820)
  useEffect(() => {
    if (ready) load(0);
  }, [ready, load]);

  const save = async (format: ResultFormat) => {
    try {
      await saveResult(tab.jobId, format);
      notify(`Saving results as ${FORMAT_LABELS[format]}`, "info");
    } catch (e) {
      notify(`Save failed: ${e instanceof Error ? e.message : e}`, "error");
    }
  };

  if (!job)
    return (
      <div className="empty-state">
        <div className="card">This analysis is no longer on the server (the Activities list was cleared, or the server restarted).</div>
      </div>
    );
  if (job.status === "running")
    return (
      <div className="empty-state">
        <Spinner label={printable(job.message) || "Running…"} />
      </div>
    );
  if (job.status !== "done")
    return (
      <div className="results-view">
        <MessageBar intent="error">
          <MessageBarBody>
            {ANALYSIS_TITLES[job.analysis ?? "check-volume"] ?? printable(job.title)} {job.status}: {printable(job.message)}
          </MessageBarBody>
        </MessageBar>
      </div>
    );

  const formats = page?.formats ?? job.result?.formats ?? [];
  const total = page?.total ?? job.result?.rows ?? 0;
  const summary = page?.summary;
  const coverage = summary?.coverage ?? {};
  const extra = summary
    ? Object.entries(summary).filter(
        ([k, v]) =>
          !["coverage", "notes", "text"].includes(k) &&
          v !== null &&
          v !== "" &&
          !(Array.isArray(v) && v.length === 0) &&
          !(typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length === 0),
      )
    : [];
  // Only where a row of this page has it: most results have no text in an old character set
  const old = !!page && !page.columns.some((c) => c.key === "text_encoding") && page.rows.some((row) => readAs(row));
  // The job message already ends with the notes; list only the ones it doesn't repeat.
  const notes = (summary?.notes ?? []).filter((n) => !(job.message ?? "").includes(n));

  return (
    <>
      <div className="commandbar">
        <Toolbar aria-label="Results commands" size="small">
          <ToolbarButton aria-label="Reload" icon={<ArrowClockwise20Regular />} onClick={() => load(offset)}>
            <span className="cmd-label">Reload</span>
          </ToolbarButton>
          <ToolbarDivider />
          {formats.map((f) => (
            <ToolbarButton key={f} icon={<Save20Regular />} onClick={() => save(f)} aria-label={`Save as ${FORMAT_LABELS[f]}`}>
              <span className="cmd-label">Save as {FORMAT_LABELS[f]}</span>
            </ToolbarButton>
          ))}
        </Toolbar>
        {loading && <Spinner size="extra-tiny" />}
      </div>
      <div className="results-view">
        <h2>{printable(tab.title)}</h2>
        {error && (
          <MessageBar intent="error">
            <MessageBarBody>{error}</MessageBarBody>
          </MessageBar>
        )}
        {job.message && <div className="results-message">{printable(job.message)}</div>}
        {Object.keys(coverage).length > 0 && (
          <dl className="facts">
            {Object.entries(coverage).map(([k, v]) => (
              <div key={k} style={{ display: "contents" }}>
                <dt>{k}</dt>
                <dd className="mono">{cell(v)}</dd>
              </div>
            ))}
          </dl>
        )}
        {extra.length > 0 && (
          <dl className="facts">
            {extra.map(([k, v]) => (
              <div key={k} style={{ display: "contents" }}>
                <dt>{k}</dt>
                <dd className="mono">
                  {Array.isArray(v) && v.every((x) => typeof x === "string")
                    ? v.map((line, i) => <div key={i}>{cell(line)}</div>)
                    : cell(v)}
                </dd>
              </div>
            ))}
          </dl>
        )}
        {notes.length > 0 && (
          <ul className="results-notes">
            {notes.map((n, i) => (
              <li key={i} className="mono">
                {printable(n)}
              </li>
            ))}
          </ul>
        )}
        {summary?.text && <pre className="results-text mono">{printable(summary.text)}</pre>}
        {page && page.columns.length > 0 && (
          <>
            <div className="results-pager" role="status">
              <span>
                {total === 0
                  ? "No rows."
                  : `Rows ${formatCount(offset + 1)}–${formatCount(Math.min(offset + PAGE, total))} of ${formatCount(total)}`}
              </span>
              <Button
                size="small"
                icon={<ChevronLeft20Regular />}
                disabled={offset === 0 || loading}
                onClick={() => load(Math.max(0, offset - PAGE))}
                aria-label="Previous page"
              />
              <Button
                size="small"
                icon={<ChevronRight20Regular />}
                disabled={offset + PAGE >= total || loading}
                onClick={() => load(offset + PAGE)}
                aria-label="Next page"
              />
            </div>
            {page.rows.length > 0 && (
              <div className="results-table-wrap" role="region" aria-label="Result rows" tabIndex={0}>
                <table className="results-table">
                  <thead>
                    <tr>
                      {page.columns.map((c) => (
                        <th key={c.key} scope="col">
                          {c.label}
                        </th>
                      ))}
                      {old && <th scope="col">text read as</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {page.rows.map((row, i) => (
                      <tr key={offset + i} className={row.severity === "inconsistent" ? "inconsistent" : undefined}>
                        {page.columns.map((c) => {
                          const text = cell(row[c.key]);
                          return (
                            <td key={c.key} title={text.length > 60 ? text : undefined}>
                              {job.analysis === "carve" && c.key === "file" ? (
                                <Button size="small" appearance="subtle" onClick={() => setViewing({ row: offset + i, name: text })}
                                        aria-label={`View ${text}`}>
                                  {text}
                                </Button>
                              ) : <PathText path={text} />}
                            </td>
                          );
                        })}
                        {old && <td>{printable(readAs(row))}</td>}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>
      {viewing && <CarvedViewer jobId={tab.jobId} row={viewing.row} name={viewing.name} onClose={closeViewer} />}
    </>
  );
}
