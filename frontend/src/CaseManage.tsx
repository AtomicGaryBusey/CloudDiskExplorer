// The case itself, from the title bar: open or make one, set its authority, check its record, draft its report,
// close it (feature case-manage). The same lines `cdexp case` writes in a terminal, marked `via: gui`.
import { useCallback, useEffect, useState } from "react";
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
  Menu,
  MenuDivider,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
  MessageBar,
  MessageBarBody,
  Spinner,
  Tooltip,
} from "@fluentui/react-components";
import { ArrowUp16Regular, Dismiss16Regular, Folder16Regular, History16Regular } from "@fluentui/react-icons";
import { api, type CaseCheck, type CaseStatus, type FolderList, type RecentCase } from "./api";
import { printable } from "./format";

type Notify = (text: string, intent: "success" | "error") => void;
type Which = "open" | "authority" | "verify" | "close" | "closed" | null;

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** The title bar's case badge, as a menu of everything a case can have done to it. */
export function CaseMenu({
  status,
  refresh,
  notify,
  onNotes,
}: {
  status: CaseStatus;
  refresh: () => void;
  notify: Notify;
  onNotes: () => void;
}) {
  const [which, setWhich] = useState<Which>(null);
  const done = () => {
    setWhich(null);
    refresh();
  };
  const report = (format: "md" | "json") => saveReport(format, undefined, notify);
  return (
    <>
      <Menu>
        <Tooltip
          relationship="description"
          content={
            status.open
              ? `What this GUI reads or exports is recorded in ${printable(status.record)}` +
                (status.authority ? `; authority: ${printable(status.authority)}` : "; no authority recorded")
              : "Nothing is recorded until a case is open. Click to open or start one"
          }
        >
          <MenuTrigger disableButtonEnhancement>
            <button type="button" className={status.open ? "case-status case-open" : "case-status"}>
              {status.open ? `Case: ${printable(status.name ?? "")} · recording` : "No case open"}
            </button>
          </MenuTrigger>
        </Tooltip>
        <MenuPopover>
          <MenuList>
            {status.open ? (
              <>
                <MenuItem onClick={onNotes}>Notes and bookmarks…</MenuItem>
                <MenuItem onClick={() => setWhich("authority")}>Set the authority…</MenuItem>
                <MenuItem onClick={() => setWhich("verify")}>Check the record…</MenuItem>
                <MenuItem onClick={() => report("md")}>Draft report (Markdown)</MenuItem>
                <MenuItem onClick={() => report("json")}>Draft report (JSON)</MenuItem>
                <MenuDivider />
                <MenuItem onClick={() => setWhich("close")}>Close the case…</MenuItem>
              </>
            ) : (
              <>
                <MenuItem onClick={() => setWhich("open")}>Open or start a case…</MenuItem>
                <MenuItem onClick={() => setWhich("closed")}>Check or report on a closed case…</MenuItem>
              </>
            )}
          </MenuList>
        </MenuPopover>
      </Menu>
      {which === "open" && <OpenCaseDialog onClose={done} notify={notify} />}
      {which === "authority" && status.open && <AuthorityDialog now={status.authority} onClose={done} notify={notify} />}
      {which === "verify" && <VerifyDialog onClose={() => setWhich(null)} />}
      {which === "closed" && <ClosedCaseDialog onClose={() => setWhich(null)} notify={notify} />}
      {which === "close" && <CloseCaseDialog name={status.open ? (status.name ?? "") : ""} onClose={done} refresh={refresh} />}
    </>
  );
}

/** The draft report of the open case, or of the record in `dir`, saved by the browser. */
async function saveReport(format: "md" | "json", dir: string | undefined, notify: Notify) {
  try {
    const draft = await api.caseReport(format, dir);
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([draft.body], { type: "text/plain;charset=utf-8" }));
    link.download = draft.name;
    link.click();
    URL.revokeObjectURL(link.href);
    const noticed = (draft.warnings ?? []).map(printable).join("; ");
    notify(
      (draft.verifies ? `Draft report saved as ${draft.name}` : `Draft saved, but the record does NOT verify (see the draft)`) +
        (noticed && `. Before it is signed: ${noticed}.`),
      draft.verifies && !noticed ? "success" : "error",
    );
  } catch (e) {
    notify(message(e), "error");
  }
}

/** A closed case's record, by its folder: checked, or its report drafted, without opening it (nothing is written
 *  to it). */
function ClosedCaseDialog({ onClose, notify }: { onClose: () => void; notify: Notify }) {
  const [dir, setDir] = useState("");
  const [browse, setBrowse] = useState(false);
  const [check, setCheck] = useState<CaseCheck | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    setError(null);
    setCheck(null);
    try {
      setCheck(await api.caseVerify(dir.trim()));
    } catch (e) {
      setError(message(e));
    }
    setBusy(false);
  };
  const named = dir.trim().length > 0;
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 640 }}>
        <DialogBody>
          <DialogTitle>A closed case</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <span>Check a case&apos;s examination record, or draft its report, without opening the case. Nothing is added to the record.</span>
            <Field label="Case folder" required>
              <div style={{ display: "flex", gap: 6 }}>
                <Input
                  style={{ flex: 1 }}
                  value={dir}
                  onChange={(_, d) => {
                    setDir(d.value);
                    setCheck(null);
                  }}
                  placeholder="Full path of the folder"
                  aria-label="Case folder"
                />
                <Button onClick={() => setBrowse(!browse)}>{browse ? "Hide" : "Browse…"}</Button>
              </div>
            </Field>
            {browse && (
              <FolderPicker
                path={dir.trim()}
                onPick={(where) => {
                  setDir(where);
                  setCheck(null);
                }}
              />
            )}
            {error && <MessageBar intent="error"><MessageBarBody>{printable(error)}</MessageBarBody></MessageBar>}
            {check && <CheckResult check={check} />}
          </DialogContent>
          <DialogActions>
            <Button appearance="primary" disabled={!named || busy} onClick={run}>Check</Button>
            <Button disabled={!named} onClick={() => saveReport("md", dir.trim(), notify)}>Report (.md)</Button>
            <Button disabled={!named} onClick={() => saveReport("json", dir.trim(), notify)}>Report (.json)</Button>
            <Button onClick={onClose}>Close</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

/** Choose a folder of this computer: its folders only, one level at a time. */
function FolderPicker({ path, onPick }: { path: string; onPick: (path: string) => void }) {
  const [list, setList] = useState<FolderList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hidden, setHidden] = useState(false);
  const [naming, setNaming] = useState<string | null>(null);   // the new folder's name while it is typed
  const load = useCallback((where?: string, withHidden?: boolean) => {
    setError(null);
    api.folders(where, withHidden).then(setList, (e) => setError(message(e)));
  }, []);
  useEffect(() => {
    load(path || undefined);
    // only when opened: typing in the field does not relist on each key
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  if (error && !list) return <MessageBar intent="warning"><MessageBarBody>{error}</MessageBarBody></MessageBar>;
  if (!list) return <Spinner size="tiny" label="Listing folders…" />;
  const go = (where: string) => {
    load(where, hidden);
    onPick(where);
  };
  const sep = list.path.includes("\\") ? "\\" : "/";
  return (
    <div className="folder-picker" role="group" aria-label="Folders">
      <div className="folder-picker-bar">
        <Button size="small" icon={<ArrowUp16Regular />} disabled={!list.parent} onClick={() => list.parent && go(list.parent)}>
          Up
        </Button>
        <Button size="small" onClick={() => go(list.home)}>Home</Button>
        {list.roots.length > 1 &&
          list.roots.map((root) => (
            <Button key={root} size="small" appearance="subtle" onClick={() => go(root)}>
              {root}
            </Button>
          ))}
        <Button size="small" onClick={() => setNaming(naming === null ? "" : null)}>
          New folder
        </Button>
        <Checkbox
          checked={hidden}
          label="Show hidden folders"
          onChange={(_, d) => {
            setHidden(!!d.checked);
            load(list.path, !!d.checked);
          }}
        />
      </div>
      {naming !== null && (
        <div style={{ display: "flex", gap: 6, alignItems: "center", margin: "4px 0" }}>
          <Input
            size="small"
            value={naming}
            maxLength={255}
            aria-label="New folder's name"
            placeholder="Name of the new folder"
            onChange={(_, d) => setNaming(d.value)}
          />
          <Button
            size="small"
            appearance="primary"
            disabled={!naming.trim()}
            onClick={() => {
              setError(null);
              api.newFolder(list.path, naming.trim(), hidden).then(
                (made) => {
                  setList(made);
                  setNaming(null);
                  onPick(made.made);
                },
                (e) => setError(message(e)),
              );
            }}
          >
            Make it
          </Button>
        </div>
      )}
      {error && <MessageBar intent="warning"><MessageBarBody>{error}</MessageBarBody></MessageBar>}
      <ul className="folder-picker-list">
        {list.folders.map((name) => (
          <li key={name}>
            <button type="button" onClick={() => go(list.path.endsWith(sep) ? list.path + name : list.path + sep + name)}>
              <Folder16Regular /> {printable(name)}
            </button>
          </li>
        ))}
        {list.folders.length === 0 && <li className="folder-picker-empty">No folders here</li>}
        {list.cut && <li className="folder-picker-empty">More folders than are listed: type the path</li>}
      </ul>
    </div>
  );
}

function OpenCaseDialog({ onClose, notify }: { onClose: () => void; notify: Notify }) {
  const [dir, setDir] = useState("");
  const [name, setName] = useState("");
  const [authority, setAuthority] = useState("");
  const [browse, setBrowse] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [holds, setHolds] = useState<boolean | null>(null);
  const [recent, setRecent] = useState<RecentCase[]>([]);

  useEffect(() => {
    // the case folders this GUI opened before, newest first (a convenience: none if the list cannot be read)
    api.caseRecent().then(setRecent, () => setRecent([]));
  }, []);

  const forget = (folder: string) => {
    api.caseForget(folder).then(setRecent, (e) => setError(message(e)));
  };

  useEffect(() => {
    // whether the folder named already holds a record: opening it then continues that record
    if (!dir.trim()) return setHolds(null);
    const timer = window.setTimeout(() => {
      api.folders(dir.trim()).then((found) => setHolds(found.has_record), () => setHolds(false));
    }, 300);
    return () => window.clearTimeout(timer);
  }, [dir]);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const opened = await api.caseOpen(dir.trim(), name.trim() || null, authority.trim() || null);
      notify(
        opened.open
          ? `Case ${printable(opened.name ?? "")} ${opened.reopened ? "reopened" : "opened"}: recording in ${printable(opened.record)}`
          : "Case opened",
        "success",
      );
      onClose();
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 640 }}>
        <DialogBody>
          <DialogTitle>Open or start a case</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <span>
              While a case is open, what cdexp reads, exports and runs (here and in a terminal) is written to an
              examination record in the case folder, each line chained to the one before it.
            </span>
            <Field
              label="Case folder"
              required
              hint={
                holds
                  ? "This folder holds a record: it is checked, then continued."
                  : "A new folder is made if it does not exist. Keep it off the evidence."
              }
            >
              <div style={{ display: "flex", gap: 6 }}>
                <Input style={{ flex: 1 }} value={dir} onChange={(_, d) => setDir(d.value)} placeholder="Full path of the folder" aria-label="Case folder" />
                <Button onClick={() => setBrowse(!browse)}>{browse ? "Hide" : "Browse…"}</Button>
              </div>
            </Field>
            {browse && <FolderPicker path={dir.trim()} onPick={setDir} />}
            {recent.length > 0 && (
              <div role="list" aria-label="Recently opened cases" style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                <span style={{ fontSize: 12, opacity: 0.8 }}>Recently opened cases</span>
                {recent.map((r) => (
                  <div key={r.dir} role="listitem" style={{ display: "flex", alignItems: "center", gap: 4 }}>
                    <Button
                      appearance="subtle"
                      size="small"
                      icon={<History16Regular />}
                      style={{ flex: 1, justifyContent: "flex-start", minWidth: 0 }}
                      onClick={() => setDir(r.dir)}
                      title={`${r.dir}\nOpened ${r.opened}${r.record ? "" : "; the folder no longer holds a record"}`}
                    >
                      <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {printable(r.dir)}
                      </span>
                      {!r.record && <span style={{ marginLeft: 6, opacity: 0.7 }}>(no record)</span>}
                    </Button>
                    <Tooltip content="Take it off this list (the folder and its record are not touched)" relationship="label">
                      <Button appearance="subtle" size="small" icon={<Dismiss16Regular />} onClick={() => forget(r.dir)} />
                    </Tooltip>
                  </div>
                ))}
              </div>
            )}
            <Field label="Case name or number" hint="Recorded on every line. Left empty: the folder's name.">
              <Input value={name} maxLength={200} onChange={(_, d) => setName(d.value)} />
            </Field>
            <Field label="Authority" hint="The warrant, consent or instruction the examination is under. It can be set or changed later.">
              <Input value={authority} maxLength={500} onChange={(_, d) => setAuthority(d.value)} />
            </Field>
            {error && <MessageBar intent="error"><MessageBarBody>{printable(error)}</MessageBarBody></MessageBar>}
          </DialogContent>
          <DialogActions>
            <Button appearance="primary" disabled={busy || !dir.trim()} onClick={submit}>
              {holds ? "Reopen case" : "Open case"}
            </Button>
            <Button disabled={busy} onClick={onClose}>Cancel</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

function AuthorityDialog({ now, onClose, notify }: { now: string | null; onClose: () => void; notify: Notify }) {
  const [text, setText] = useState(now ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    try {
      await api.caseAuthority(text.trim());
      notify(text.trim() ? "Authority recorded, from this line on" : "Authority cleared, from this line on", "success");
      onClose();
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }}>
        <DialogBody>
          <DialogTitle>Authority</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <Field label="Authority" hint="Recorded with each action from now on. Earlier lines keep what they had.">
              <Input value={text} maxLength={500} onChange={(_, d) => setText(d.value)} />
            </Field>
            {error && <MessageBar intent="error"><MessageBarBody>{printable(error)}</MessageBarBody></MessageBar>}
          </DialogContent>
          <DialogActions>
            <Button appearance="primary" disabled={busy} onClick={submit}>Record</Button>
            <Button disabled={busy} onClick={onClose}>Cancel</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

function CheckResult({ check }: { check: CaseCheck }) {
  const good = check.problems.length === 0;
  return (
    <>
      <MessageBar intent={good ? "success" : "error"}>
        <MessageBarBody>
          {good
            ? `The record verifies: ${check.lines} lines, each chained to the one before it.`
            : `The record does NOT verify: ${check.problems.length} problem${check.problems.length === 1 ? "" : "s"} in ${check.lines} lines.`}
        </MessageBarBody>
      </MessageBar>
      {!good && (
        <ul className="case-problems">
          {check.problems.slice(0, 50).map((problem, i) => (
            <li key={i}>{printable(problem)}</li>
          ))}
        </ul>
      )}
      <Field label="Last hash" hint="Put it in your notes: a later rewrite of the record cannot match it.">
        <div style={{ display: "flex", gap: 6 }}>
          <Input style={{ flex: 1 }} readOnly value={check.last_hash ?? ""} aria-label="Last hash" className="mono" />
          <Button onClick={() => navigator.clipboard?.writeText(check.last_hash ?? "")}>Copy</Button>
        </div>
      </Field>
      <span className="case-record-path">{printable(check.record)}</span>
    </>
  );
}

function VerifyDialog({ onClose }: { onClose: () => void }) {
  const [check, setCheck] = useState<CaseCheck | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.caseVerify().then(setCheck, (e) => setError(message(e)));
  }, []);
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 640 }}>
        <DialogBody>
          <DialogTitle>Check the record</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {error && <MessageBar intent="error"><MessageBarBody>{printable(error)}</MessageBarBody></MessageBar>}
            {!check && !error && <Spinner size="tiny" label="Checking each line against the one before it…" />}
            {check && <CheckResult check={check} />}
          </DialogContent>
          <DialogActions>
            <Button appearance="primary" onClick={onClose}>Close</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

function CloseCaseDialog({ name, onClose, refresh }: { name: string; onClose: () => void; refresh: () => void }) {
  const [check, setCheck] = useState<CaseCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    try {
      setCheck(await api.caseClose());
      refresh(); // the badge behind this box stops saying "recording" at once
    } catch (e) {
      setError(message(e));
    }
    setBusy(false);
  };
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 640 }}>
        <DialogBody>
          <DialogTitle>{check ? "Case closed" : `Close case ${printable(name)}?`}</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {!check && (
              <span>
                After this, nothing cdexp does is recorded until a case is open again. A job still running ends in
                this case&apos;s record all the same. The record stays in its folder and can be reopened.
              </span>
            )}
            {error && <MessageBar intent="error"><MessageBarBody>{printable(error)}</MessageBarBody></MessageBar>}
            {check && <CheckResult check={check} />}
          </DialogContent>
          <DialogActions>
            {!check && (
              <Button appearance="primary" disabled={busy} onClick={submit}>Close the case</Button>
            )}
            <Button disabled={busy} onClick={onClose}>{check ? "Done" : "Cancel"}</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
