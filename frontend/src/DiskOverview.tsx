import { Button, Field, Input, MessageBar, MessageBarBody, Spinner } from "@fluentui/react-components";
import { Fragment, useState } from "react";
import { DataUsage16Regular, DatabaseSearch20Regular, LockClosed16Regular, LockOpen16Regular, Open16Regular } from "@fluentui/react-icons";
import { api, ApiError, encryptionName, isLocked, type Job, type VolumeInfo } from "./api";
import type { DiskState } from "./ExplorerTree";
import { fileToBase64, MAX_KEY_FILE } from "./Dialogs";
import { formatBytes, formatCount, fsLabel, printable } from "./format";

interface Props {
  name: string;
  state: DiskState | undefined;
  jobs: Job[];
  onOpenVolume: (label: string) => void;
  onBuildIndex: (label: string) => void;
  onUnlock: (volume: VolumeInfo) => void;
  onRetry: () => void;
  onPageRanges: () => void;
  onCheckDisk: () => void;
  onCheckImage: () => void;
}

export function DiskOverview({ name, state, jobs, onOpenVolume, onBuildIndex, onUnlock, onRetry, onPageRanges, onCheckDisk, onCheckImage }: Props) {
  if (state === undefined || state === "loading")
    return (
      <div className="empty-state">
        <Spinner label={`Opening ${name}…`} />
      </div>
    );
  if ("error" in state && state.code === "image_locked")
    return <ImageUnlock name={name} message={state.error} onUnlocked={onRetry} />;
  if ("error" in state)
    return (
      <div className="disk-overview">
        <MessageBar intent="error">
          <MessageBarBody>{state.error}</MessageBarBody>
        </MessageBar>
        <p>
          {/EBS|aws:/.test(state.error)
            ? "If your AWS sign-in has expired, run aws login (or aws sso login) and retry."
            : /gcp|IAP|reader VM/.test(state.error)
              ? "A Google Cloud disk is read through its reader VM: check that gcloud is signed in and the VM is running (gcp open), then retry."
              : "If the SAS URL has expired, add the disk again under the same name with a new URL."}{" "}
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
        <dd>{state.image ? printable(state.image) : state.vhd ? `${state.vhd.type} VHD` : "raw image (no VHD footer)"}</dd>
        {(state.evidence ?? []).map((e) => (
          <Fragment key={e.key}>
            <dt>{printable(e.key[0].toUpperCase() + e.key.slice(1))}</dt>
            <dd className={/MD5|SHA-1|GUID/.test(e.key) ? "mono" : undefined}>{printable(e.value)}</dd>
          </Fragment>
        ))}
        {(state.evidence ?? []).length > 0 && (
          <>
            <dt>Image check</dt>
            <dd>
              <Button size="small" icon={<DataUsage16Regular />} onClick={onCheckImage}>
                Check image…
              </Button>
            </dd>
          </>
        )}
        {state.written_bytes !== null && (
          <>
            <dt>Written</dt>
            <dd>
              {formatBytes(state.written_bytes)} ({((100 * state.written_bytes) / state.size).toFixed(1)}%) in{" "}
              {formatCount(state.page_ranges ?? 0)} page ranges; unwritten regions are never downloaded{" "}
              <Button size="small" icon={<DataUsage16Regular />} onClick={onPageRanges}>
                Page ranges…
              </Button>
            </dd>
          </>
        )}
        <dt>Outside the partitions</dt>
        <dd>
          <Button size="small" icon={<DataUsage16Regular />} onClick={onCheckDisk}>
            Check disk…
          </Button>
        </dd>
      </dl>
      {/* A narrow pane scrolls the table sideways rather than cutting off its last buttons. */}
      <div style={{ overflowX: "auto" }}>
      <table className="volumes-table" style={{ borderCollapse: "collapse", width: "100%" }}>
        <thead>
          <tr style={{ textAlign: "left", color: "var(--colorNeutralForeground2)" }}>
            <th style={{ padding: "4px 12px 4px 0" }}>Volume</th>
            <th style={{ padding: "4px 12px 4px 0" }}>Filesystem</th>
            <th style={{ padding: "4px 12px 4px 0", textAlign: "right" }}>Size</th>
            <th className="col-desc" style={{ padding: "4px 12px 4px 0" }}>Description</th>
            <th style={{ padding: "4px 12px 4px 0" }}>Index</th>
            <th aria-label="Actions" />
          </tr>
        </thead>
        <tbody>
          {state.volumes.map((v) => {
            const job = jobs.find(
              (j) => j.kind === "index" && j.disk === name && j.volume === v.label && j.status === "running",
            );
            const locked = isLocked(v);
            const openable = !!v.fs_type && !locked;
            // A replayed view's index says first what the view is, which its description here says already.
            const own = v.replayed && v.problems?.[0] === v.replayed.note ? 1 : 0;
            const problems = (v.problems ?? []).slice(own);
            const problemCount = (v.problem_count ?? 0) - own;
            return (
              <Fragment key={v.label}>
                <tr style={{ borderTop: "1px solid var(--colorNeutralStroke2)" }}>
                  <td style={{ padding: "6px 12px 6px 0" }} className="mono">
                    {locked && <LockClosed16Regular className="icon-locked" aria-label="Locked" />}{" "}
                    {/* A snapshot's label (0:apfs0@snap1) may break before its "@" in a narrow pane. */}
                    {printable(v.label).split("@").map((part, i) => (
                      <span key={i}>{i > 0 && <><wbr />@</>}{part}</span>
                    ))}
                  </td>
                  <td style={{ padding: "6px 12px 6px 0" }}>
                    {locked ? `${encryptionName(v.encryption)}, locked` : fsLabel(v.fs_type)}
                  </td>
                  <td style={{ padding: "6px 12px 6px 0", textAlign: "right" }}>{formatBytes(v.size)}</td>
                  <td className="col-desc" style={{ padding: "6px 12px 6px 0" }}>{printable(v.description)}</td>
                  <td style={{ padding: "6px 12px 6px 0" }}>
                    {job ? <Spinner size="extra-tiny" label="Indexing…" /> : v.indexed ? "Ready" : openable ? "Not built" : "—"}
                  </td>
                  <td style={{ padding: "6px 0" }}>
                    {/* A flex box inside the cell, not on it: a cell made flex leaves the table's layout and is
                        squeezed, cutting off its last button. */}
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6, whiteSpace: "nowrap" }}>
                      {locked ? (
                        <Button size="small" appearance="primary" icon={<LockOpen16Regular />} onClick={() => onUnlock(v)}
                                aria-label="Unlock…" title="Unlock…">
                          <span className="vol-label">Unlock…</span>
                        </Button>
                      ) : (
                        <Button size="small" icon={<Open16Regular />} disabled={!openable} onClick={() => onOpenVolume(v.label)}
                                aria-label="Open" title="Open">
                          <span className="vol-label">Open</span>
                        </Button>
                      )}
                      {!locked && v.encryption === "archive" && !v.key_saved && (
                        <Button size="small" icon={<LockOpen16Regular />} onClick={() => onUnlock(v)}
                                aria-label="Password…" title="Password…">
                          <span className="vol-label">Password…</span>
                        </Button>
                      )}
                      {openable && !v.indexed && !job && (
                        <Button
                          size="small"
                          appearance="primary"
                          icon={<DatabaseSearch20Regular />}
                          onClick={() => onBuildIndex(v.label)}
                          aria-label="Build index"
                          title="Build index"
                        >
                          <span className="vol-label">Build index</span>
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
                {v.not_replayed && !v.indexed && (       // (an index has it among its problems, below)
                  <tr>
                    <td colSpan={6} style={{ padding: "0 0 8px" }} className="volume-not-replayed">
                      The volume was not unmounted cleanly, or was in use when imaged: files can be missing or older here.
                      There is no {printable(v.label)}@replayed view of it: {printable(v.not_replayed)}.
                    </td>
                  </tr>
                )}
                {/* A row of its own, as wide as the table: in the Index column it was a few words wide. */}
                {!job && problemCount > 0 && (
                  <tr>
                    <td colSpan={6} style={{ padding: "0 0 8px" }}>
                      <details className="volume-problems" open={problemCount <= 3}>
                        <summary>
                          {problemCount} problem{problemCount === 1 ? "" : "s"} noted when volume {printable(v.label)} was
                          indexed
                        </summary>
                        <ul style={{ margin: "4px 0 0", paddingLeft: 16 }}>
                          {problems.map((problem, i) => (
                            <li key={i}>{printable(problem)}</li>
                          ))}
                        </ul>
                        {problemCount > problems.length && (
                          <div>
                            and {problemCount - problems.length} more: `cdexp index` prints them all
                          </div>
                        )}
                      </details>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
      </div>
    </div>
  );
}

/** An encrypted Apple disk image (DMG, sparse image, sparse bundle): its password, checked and saved by the server as
 *  `cdexp unlock NAME -v image` does. The password is sent once and never shown or kept here after the request. */
function ImageUnlock({ name, message, onUnlocked }: { name: string; message: string; onUnlocked: () => void }) {
  const [password, setPassword] = useState("");
  const [keyFile, setKeyFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // a password, or an encrypted AFF4 container's certificate private key, which the server takes as keyfile_base64
  // and only a key file can give (the engineering review's D-823: only a password was offered)
  const submit = async (withFile = false) => {
    setBusy(true);
    setError(null);
    try {
      if (withFile && keyFile) {
        if (keyFile.size > MAX_KEY_FILE) throw new Error(`the key file must be at most ${MAX_KEY_FILE / 1024} KiB`);
        await api.unlockImage(name, { keyfile_base64: await fileToBase64(keyFile) });
      } else {
        await api.unlockImage(name, { password });
      }
      setPassword("");
      setKeyFile(null);
      onUnlocked();
    } catch (e) {
      const text = e instanceof Error ? e.message : String(e);
      const shown = text.charAt(0).toUpperCase() + text.slice(1);   // server messages start in lower case
      setError(e instanceof ApiError && e.code === "bad_key"
        ? `${shown}. Check the ${withFile ? "key file" : "password"} and try again.` : shown);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="disk-overview">
      <MessageBar intent="warning">
        <MessageBarBody>
          <LockClosed16Regular className="icon-locked" aria-label="Locked" /> {printable(message)}
        </MessageBarBody>
      </MessageBar>
      <p>
        Cloud Disk Explorer checks the password against the image, then saves it readable only by you, as{" "}
        <span className="mono">cdexp unlock {printable(name)} -v image</span> does. Decryption happens on this computer.
      </p>
      <form
        style={{ display: "flex", gap: 8, alignItems: "end", maxWidth: 520 }}
        onSubmit={(e) => {
          e.preventDefault();
          if (password && !busy) submit();
        }}
      >
        <Field label="Image password" style={{ flex: 1 }} validationMessage={error ?? undefined}>
          <Input type="password" value={password} onChange={(_, d) => setPassword(d.value)} autoFocus disabled={busy} />
        </Field>
        <Button type="submit" appearance="primary" icon={<LockOpen16Regular />} disabled={!password || busy}>
          {busy ? "Checking…" : "Unlock"}
        </Button>
      </form>
      <form
        style={{ display: "flex", gap: 8, alignItems: "end", maxWidth: 520, marginTop: 12 }}
        onSubmit={(e) => {
          e.preventDefault();
          if (keyFile && !busy) submit(true);
        }}
      >
        <Field label="Or a key file: an AFF4 container's certificate private key (PEM)" style={{ flex: 1 }}>
          <input type="file" aria-label="Key file" disabled={busy}
                 onChange={(e) => setKeyFile(e.target.files?.[0] ?? null)} />
        </Field>
        <Button type="submit" icon={<LockOpen16Regular />} disabled={!keyFile || busy}>
          Unlock with key file
        </Button>
      </form>
    </div>
  );
}
