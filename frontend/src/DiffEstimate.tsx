// What a hashed diff would read and download, shown in the diff's dialog before it is run (diff --hash-estimate). It
// is a job of its own with the dialog's options, which reads no file's contents; closing the dialog cancels it.

import { useEffect, useRef, useState } from "react";
import { Button, Spinner } from "@fluentui/react-components";
import { api, type Job, type ResultPage } from "./api";
import { formatBytes } from "./format";

type State =
  | { key: string; status: "running" }
  | { key: string; status: "done"; page: ResultPage }
  | { key: string; status: "failed"; message: string };

const number = (x: unknown) => (typeof x === "number" ? x : 0);
const count = (x: unknown) => number(x).toLocaleString();
const bytes = (x: unknown) => formatBytes(number(x));

function sentence(s: Record<string, unknown>): string {
  const limit = typeof s.max_size === "number" ? `files of at most ${formatBytes(s.max_size)}` : "files of any size";
  let text = `Comparing contents (${limit}) would read ${count(s.files)} file(s), ${bytes(s.bytes)}`;
  if (number(s.possible_files))
    text += `, and at most ${count(s.possible_files)} more (${bytes(s.possible_bytes)}) to find moved files`;
  if (typeof s.fetch_bytes === "number") text += `; it would download ${formatBytes(s.fetch_bytes)}`;
  if (number(s.fetch_unknown_files))
    text += `; what ${count(s.fetch_unknown_files)} file(s) (${bytes(s.fetch_unknown_bytes)}) would download is not known`;
  return `${text}.`;
}

export function DiffEstimate({ disk, volume, options }: {
  disk: string;
  volume: string | null;
  /** The dialog's diff as it stands, or what is missing from it. */
  options: Record<string, unknown> | string;
}) {
  const [state, setState] = useState<State | null>(null);
  const running = useRef<string | null>(null);
  const shown = useRef(true);
  useEffect(() => {
    shown.current = true;
    return () => {
      shown.current = false;
      if (running.current) api.cancelJob(running.current).catch(() => undefined);
    };
  }, []);

  const key = JSON.stringify(options);
  const run = async () => {
    if (typeof options === "string") return setState({ key, status: "failed", message: options });
    setState({ key, status: "running" });
    try {
      let job: Job | undefined = await api.startAnalysis(disk, volume, "diff", { ...options, hash_estimate: true });
      const id = job.id;
      running.current = id;
      if (!shown.current) await api.cancelJob(id);      // closed while it was starting
      while (shown.current && (!job || job.status === "running")) {
        await new Promise((done) => setTimeout(done, 500));
        job = (await api.jobs()).find((j) => j.id === id);
        if (!job) throw new Error("The estimate's job is no longer listed.");
      }
      running.current = null;
      if (!shown.current) return;
      if (job.status !== "done") throw new Error(job.message || `The estimate was ${job.status}.`);
      const page = await api.result(id, 0, 500);
      if (shown.current) setState({ key, status: "done", page });
    } catch (e) {
      if (shown.current) setState({ key, status: "failed", message: e instanceof Error ? e.message : String(e) });
    }
  };

  const busy = state?.status === "running";
  const page = state?.status === "done" ? state.page : null;
  const places = page ? new Set(page.rows.map((r) => r.where)).size : 0;
  const remote = !!page && page.rows.some((r) => r.fetch_both !== null);
  return (
    <div className="diff-estimate">
      <Button type="button" size="small" onClick={run} disabledFocusable={busy}
              icon={busy ? <Spinner size="tiny" /> : undefined}>
        Show what hashing would read (--hash-estimate)
      </Button>
      <div role="status">
        {busy && "Counting what hashing would read…"}
        {state?.status === "failed" && `No estimate: ${state.message}`}
        {page && (state!.key === key ? sentence(page.summary) : "The options have changed: ask for the estimate again.")}
      </div>
      {page && state!.key === key && page.rows.length > 0 && (
        <div className="results-table-wrap" role="region" aria-label="Estimate by largest file size" tabIndex={0}>
          <table className="results-table">
            <caption>What each largest file size would read{remote ? " and download" : " (a local source: nothing to download)"}</caption>
            <thead>
              <tr>
                {places > 1 && <th scope="col">Place</th>}
                <th scope="col">Largest file</th>
                <th scope="col">Files</th>
                <th scope="col">Read</th>
                <th scope="col">May read too</th>
                {remote && <th scope="col">Download</th>}
              </tr>
            </thead>
            <tbody>
              {page.rows.map((r, i) => (
                <tr key={i}>
                  {places > 1 && <td>{String(r.where)}</td>}
                  <td>{typeof r.max_size === "number" ? formatBytes(r.max_size) : "no limit"}</td>
                  <td>{count(number(r.files_a) + number(r.files_b))}</td>
                  <td>{bytes(number(r.bytes_a) + number(r.bytes_b))}</td>
                  <td>{number(r.possible_files) ? `${count(r.possible_files)}, ${bytes(r.possible_bytes)}` : "none"}</td>
                  {remote && <td>{typeof r.fetch_both === "number" ? formatBytes(r.fetch_both) : "not known"}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {page && state!.key === key && (page.summary.notes ?? []).length > 0 && (
        <details>
          <summary>The estimate's notes</summary>
          {(page.summary.notes ?? []).map((n, i) => <p key={i}>{n}</p>)}
        </details>
      )}
    </div>
  );
}
