import { useEffect, useState } from "react";
import {
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  Input,
  MessageBar,
  MessageBarBody,
  Spinner,
} from "@fluentui/react-components";
import { api, type DiskSummary, type Entry, type Job } from "./api";

export function AddDiskDialog({
  open,
  onClose,
  onAdded,
}: {
  open: boolean;
  onClose: () => void;
  onAdded: (disk: DiskSummary) => void;
}) {
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setName("");
      setUrl("");
      setError(null);
    }
  }, [open]);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const disk = await api.addDisk(name.trim(), url.trim());
      setUrl(""); // don't keep the SAS URL in memory longer than needed
      onAdded(disk);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(_, data) => !data.open && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Add disk</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <span>
                Connect to a disk snapshot through a read-only SAS URL. azvhd reads only the parts it needs, using
                HTTP range requests, and never writes to the disk.
              </span>
              <Field label="Display name" required hint="A short name, e.g. web01-os">
                <Input value={name} onChange={(_, d) => setName(d.value)} autoFocus maxLength={100} />
              </Field>
              <Field
                label="SAS URL"
                required
                hint="Paste the URL, or enter @/path/to/file.sas to read it from a file (so a renewed SAS is picked up), or the path of a local image. The URL is stored with 0600 permissions and is never shown again."
              >
                <Input
                  type="password"
                  value={url}
                  onChange={(_, d) => setUrl(d.value)}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="https://….blob.core.windows.net/…?sv=…&sig=…"
                />
              </Field>
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose}>Cancel</Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || !name.trim() || !url.trim()}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                Add
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

export interface ExportRequest {
  disk: string;
  volume: string;
  entries: Entry[]; // empty: export the folder itself
  folder: Entry | null;
}

export function ExportDialog({
  request,
  home,
  onClose,
  onStarted,
}: {
  request: ExportRequest | null;
  home: string;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const [output, setOutput] = useState("");
  const [deleted, setDeleted] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (request) {
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
      setOutput(`${home}/azvhd-export/${request.disk.replace(/[^\w.-]+/g, "_")}-${stamp}`);
      setDeleted(request.entries.some((e) => e.deleted));
      setError(null);
    }
  }, [request, home]);

  if (!request) return null;
  const items = request.entries.length ? request.entries : request.folder ? [request.folder] : [];
  const folders = items.filter((e) => e.kind === "dir").length;
  const what =
    items.length === 1
      ? `${items[0].path}${items[0].kind === "dir" ? " (with everything under it)" : ""}`
      : `${items.length} items${folders ? ` (${folders} folder(s), recursively)` : ""}`;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const { job } = await api.exportFiles(request.disk, request.volume, items, output.trim(), deleted);
      onStarted(job);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, data) => !data.open && onClose()}>
      <DialogSurface style={{ maxWidth: 600 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Export</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <span>
                Export <b className="mono">{what}</b> from {request.disk} / volume {request.volume}. Each file gets MD5,
                SHA-1 and SHA-256 hashes in <span className="mono">azvhd-manifest.csv</span> (the same format as{" "}
                <span className="mono">azvhd cp</span>). Existing files are never overwritten.
              </span>
              <Field label="Output folder on this computer" required hint="An absolute path; created if needed.">
                <Input value={output} onChange={(_, d) => setOutput(d.value)} className="mono" />
              </Field>
              <Checkbox
                checked={deleted}
                onChange={(_, d) => setDeleted(!!d.checked)}
                label="Include deleted files (best effort: their clusters may have been reused)"
              />
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose}>Cancel</Button>
              <Button appearance="primary" type="submit" disabled={busy || !output.trim() || !items.length}>
                Export
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
