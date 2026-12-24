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
  MessageBar,
  MessageBarBody,
  Spinner,
  Textarea,
} from "@fluentui/react-components";
import { api, type CaseNoteLine, type Entry } from "./api";
import { printable } from "./format";

/** The longest note the server records (case.MAX_NOTE). */
const MAX_NOTE = 65536;

export interface BookmarkRequest {
  disk: string;
  volume: string;
  entry: Entry;
}

/** Bookmark one entry in the open case's record (POST .../bookmark): where it is and what it was, with a note. */
export function BookmarkDialog({
  request,
  onClose,
  notify,
}: {
  request: BookmarkRequest | null;
  onClose: () => void;
  notify: (text: string, intent: "success" | "error") => void;
}) {
  const [note, setNote] = useState("");
  const [hash, setHash] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (request) {
      setNote("");
      setHash(request.entry.kind === "file");
      setBusy(false);
      setError(null);
    }
  }, [request]);

  if (!request) return null;
  const isFile = request.entry.kind === "file";
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const line = await api.bookmark(request.disk, request.volume, request.entry, note, isFile && hash);
      notify(`Bookmarked ${printable(request.entry.path)} (record line ${line.seq})`, "success");
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, data) => !data.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }} aria-label="Bookmark">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Bookmark</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <span>
                Record <b>{printable(request.entry.path)}</b> from {printable(request.disk)} / volume{" "}
                {printable(request.volume)} in the case's examination record: where it is, its size and times, and your
                note. The line is chained like every other, so a later change to it shows.
              </span>
              <Field label="Note (optional)">
                <Textarea
                  value={note}
                  onChange={(_, data) => setNote(data.value)}
                  maxLength={MAX_NOTE}
                  resize="vertical"
                  aria-label="Bookmark note"
                />
              </Field>
              {isFile && (
                <Checkbox
                  checked={hash}
                  onChange={(_, data) => setHash(!!data.checked)}
                  label="Read the file and record its SHA-256"
                />
              )}
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{printable(error)}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button appearance="secondary" onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button appearance="primary" type="submit" disabled={busy} icon={busy ? <Spinner size="tiny" /> : undefined}>
                Bookmark
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

/** The open case's notes and bookmarks (GET /api/case/notes), and a note to add (POST /api/case/note). */
export function NotesDialog({
  open,
  caseName,
  onClose,
  notify,
}: {
  open: boolean;
  caseName: string | null;
  onClose: () => void;
  notify: (text: string, intent: "success" | "error") => void;
}) {
  const [lines, setLines] = useState<CaseNoteLine[] | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () =>
    api.caseNotes().then(
      (found) => {
        setLines(found);
        setError(null);
      },
      (e) => setError(e instanceof Error ? e.message : String(e)),
    );

  useEffect(() => {
    if (open) {
      setLines(null);
      setText("");
      setBusy(false);
      setError(null);
      load();
    }
  }, [open]);

  if (!open) return null;
  const add = async () => {
    setBusy(true);
    try {
      const line = await api.caseNote(text);
      notify(`Note recorded (record line ${line.seq})`, "success");
      setText("");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, data) => !data.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 720 }} aria-label="Case notes">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            add();
          }}
        >
          <DialogBody>
            <DialogTitle>Notes{caseName ? `: ${printable(caseName)}` : ""}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div className="case-notes" role="list" aria-label="Notes and bookmarks" style={{ maxHeight: 320, overflow: "auto" }}>
                {lines === null && !error && <Spinner size="tiny" label="Reading the record" />}
                {lines && lines.length === 0 && <span>No notes or bookmarks in this case yet.</span>}
                {lines?.map((line) => (
                  <div key={line.seq} role="listitem" className="case-note">
                    <div className="case-note-head">
                      {printable(line.at)} · line {line.seq} · {printable(line.examiner ?? "")}
                      {line.written_by && <> · written by {printable(line.written_by)}</>}
                      {line.item && (
                        <>
                          {" "}· bookmark <b>{printable(line.item.path)}</b> on {printable(line.item.disk)} / {printable(line.item.volume)}
                          {line.item.sha256 && <> · SHA-256 {printable(line.item.sha256)}</>}
                          {line.item.sha256_note && <> ({printable(line.item.sha256_note)})</>}
                        </>
                      )}
                    </div>
                    {line.text && (
                      <div className="case-note-text">
                        {line.text.split(/\r?\n/).map((part, i) => (
                          <div key={i}>{printable(part) || "\u00a0"}</div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <Field label="Add a note">
                <Textarea
                  value={text}
                  onChange={(_, data) => setText(data.value)}
                  maxLength={MAX_NOTE}
                  resize="vertical"
                  aria-label="New note"
                />
              </Field>
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{printable(error)}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button appearance="secondary" onClick={onClose} disabled={busy}>
                Close
              </Button>
              <Button appearance="primary" type="submit" disabled={busy || !text.trim()} icon={busy ? <Spinner size="tiny" /> : undefined}>
                Add note
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
