// The Azure view: `cdexp azure disks`, `open`, `renew` and `close`, through the signed-in az account.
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
  Dropdown,
  Field,
  Input,
  MessageBar,
  MessageBarBody,
  Option,
  Spinner,
  Tooltip,
} from "@fluentui/react-components";
import { ArrowClockwise20Regular, Delete16Regular, Open16Regular, ArrowSync16Regular, ShieldCheckmark16Regular } from "@fluentui/react-icons";
import { azureOpenedName, matchesSearch } from "./format";
import { ResourceSearch } from "./ResourceSearch";
import { api, type AzureOpened, type AzureResource, type AzureSubscription, type Job } from "./api";

type Dialogs =
  | { kind: "open"; resource: AzureResource }
  | { kind: "renew"; name: string }
  | { kind: "preserve"; name: string }
  | { kind: "close"; name: string; opened: AzureOpened }
  | null;

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function AzurePanel({
  width,
  jobs,
  onStarted,
  onChanged,
  notify,
}: {
  width: number;
  jobs: Job[];
  onStarted: (job: Job) => void;
  /** The saved disk list changed (a name was opened or closed). */
  onChanged: () => void;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
}) {
  const [subs, setSubs] = useState<AzureSubscription[] | null>(null);
  const [sub, setSub] = useState("");
  const [resources, setResources] = useState<AzureResource[] | null>(null);
  const [opened, setOpened] = useState<Record<string, AzureOpened> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [dialog, setDialog] = useState<Dialogs>(null);
  const [search, setSearch] = useState("");

  const loadOpened = useCallback(async () => {
    try {
      setOpened(await api.azureOpened());
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  const loadResources = useCallback(async (id: string) => {
    if (!id) return;
    setLoading(true);
    setResources(null);
    try {
      setResources(await api.azureResources(id));
      setError(null);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    api.azureSubscriptions().then(
      (list) => {
        setSubs(list);
        const chosen = (list.find((s) => s.isDefault) ?? list[0])?.id ?? "";
        setSub(chosen);
        loadResources(chosen);
      },
      (e) => {
        setSubs([]);
        setError(errorText(e));
      },
    );
    loadOpened();
  }, [loadResources, loadOpened]);

  // An open job finishing changes what is opened and saved.
  const running = jobs.filter((j) => j.kind === "azure" && j.status === "running").length;
  useEffect(() => {
    if (running === 0) loadOpened();
  }, [running, loadOpened]);

  return (
    <nav className="sidebar azure-panel" style={{ width }} aria-label="Azure">
      <div className="pane-header">
        Azure
        <span className="spacer" />
        <Tooltip content="Refresh" relationship="label">
          <Button
            size="small"
            appearance="subtle"
            icon={<ArrowClockwise20Regular />}
            onClick={() => {
              loadResources(sub);
              loadOpened();
            }}
          />
        </Tooltip>
      </div>
      <div className="tree-scroll">
        {error && (
          <div className="azure-section">
            <MessageBar intent="error">
              <MessageBarBody>{error}</MessageBarBody>
            </MessageBar>
          </div>
        )}
        <div className="azure-section">
          <b>Opened</b>
          {opened === null ? (
            <Spinner size="extra-tiny" />
          ) : Object.keys(opened).length === 0 ? (
            <span className="tree-hint">Nothing opened with azure open.</span>
          ) : (
            Object.entries(opened).map(([name, o]) => (
              <div className="azure-row" key={name}>
                <span className="name">{name}</span>
                <span className="meta">
                  {azureOpenedName(o)} · SAS expires {new Date(o.expires * 1000).toLocaleString()}
                  {o.created_by_cdexp ? " · snapshot made by Cloud Disk Explorer" : ""}
                </span>
                <span className="actions">
                  <Button size="small" icon={<ArrowSync16Regular />} onClick={() => setDialog({ kind: "renew", name })}>
                    Renew…
                  </Button>
                  <Button size="small" icon={<ShieldCheckmark16Regular />} onClick={() => setDialog({ kind: "preserve", name })}>
                    Preserve…
                  </Button>
                  <Button size="small" icon={<Delete16Regular />} onClick={() => setDialog({ kind: "close", name, opened: o })}>
                    Close…
                  </Button>
                </span>
              </div>
            ))
          )}
        </div>
        <div className="azure-section">
          <Field label="Subscription">
            <Dropdown
              size="small"
              placeholder={subs === null ? "Loading…" : "No subscriptions"}
              disabled={!subs?.length}
              selectedOptions={sub ? [sub] : []}
              value={subs?.find((s) => s.id === sub)?.name ?? ""}
              onOptionSelect={(_, d) => {
                const id = d.optionValue ?? "";
                setSub(id);
                loadResources(id);
              }}
            >
              {(subs ?? []).map((s) => (
                <Option key={s.id} value={s.id} text={s.name}>
                  {s.name}
                </Option>
              ))}
            </Dropdown>
          </Field>
          <b>Disks and snapshots</b>
          {loading && <Spinner size="extra-tiny" label="Listing…" labelPosition="after" />}
          {resources?.length === 0 && <span className="tree-hint">None in this subscription.</span>}
          {!!resources?.length && (
            <ResourceSearch
              value={search}
              onChange={setSearch}
              shown={resources.filter((r) => matchesSearch(r.name, search)).length}
              total={resources.length}
              noun="disks and snapshots"
            />
          )}
          {(resources ?? []).filter((r) => matchesSearch(r.name, search)).map((r) => (
            <div className="azure-row" key={r.id}>
              <span className="name">{r.name}</span>
              <span className="meta">
                {r.kind} · {r.resourceGroup} · {r.location} · {r.osType ?? "-"} · {r.sizeGb ?? "?"} GB · {r.state ?? "-"}
                {r.vm ? ` · VM ${r.vm}` : ""}
                {r.source ? ` · from ${r.source}` : ""}
              </span>
              <span className="actions">
                <Button size="small" icon={<Open16Regular />} onClick={() => setDialog({ kind: "open", resource: r })}>
                  Open…
                </Button>
              </span>
              {r.warning && <span className="warn">⚠ {r.warning}</span>}
            </div>
          ))}
        </div>
      </div>
      {dialog?.kind === "open" && (
        <OpenDialog
          resource={dialog.resource}
          subscription={sub}
          onClose={() => setDialog(null)}
          onStarted={(job) => {
            setDialog(null);
            onStarted(job);
            notify(`Opening ${dialog.resource.name}; see Activities`, "info");
          }}
        />
      )}
      {dialog?.kind === "preserve" && (
        <PreserveDialog
          name={dialog.name}
          onClose={() => setDialog(null)}
          onStarted={(job) => {
            setDialog(null);
            onStarted(job);
            notify(`Preserving ${dialog.name}; see Activities`, "info");
          }}
        />
      )}
      {dialog?.kind === "renew" && (
        <RenewDialog
          name={dialog.name}
          onClose={() => setDialog(null)}
          onDone={(expires) => {
            setDialog(null);
            notify(`Renewed ${dialog.name} until ${new Date(expires * 1000).toLocaleString()}`, "success");
            loadOpened();
          }}
        />
      )}
      {dialog?.kind === "close" && (
        <CloseDialog
          name={dialog.name}
          opened={dialog.opened}
          onClose={() => setDialog(null)}
          onDone={() => {
            setDialog(null);
            notify(`Closed ${dialog.name}`, "success");
            loadOpened();
            onChanged();
          }}
        />
      )}
    </nav>
  );
}

function OpenDialog({
  resource,
  subscription,
  onClose,
  onStarted,
}: {
  resource: AzureResource;
  subscription: string;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const [name, setName] = useState(resource.name.replace(/[^\w.-]+/g, "-").slice(0, 60));
  const [duration, setDuration] = useState("4h");
  const [snapshot, setSnapshot] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isDisk = resource.kind === "disk";

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onStarted(await api.azureOpen({ target: resource.id, name: name.trim(), snapshot, duration: duration.trim(), subscription }));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Open {resource.name}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                Grants a read-only SAS on the {isDisk ? "disk's new snapshot" : "snapshot"} and saves it under a short name, as{" "}
                <span className="mono">cdexp azure open</span> does.
              </span>
              <Field label="Name" required hint="The name the disk gets in the Explorer and in cdexp commands.">
                <Input value={name} onChange={(_, d) => setName(d.value)} maxLength={100} />
              </Field>
              <Field label="SAS lifetime (--duration)" hint="For example 30m, 4h, 1d.">
                <Input className="mono" value={duration} onChange={(_, d) => setDuration(d.value)} />
              </Field>
              {isDisk && (
                <>
                  <MessageBar intent="warning">
                    <MessageBarBody>
                      This is a disk. Cloud Disk Explorer reads snapshots only, so the disk itself is never touched: it must
                      create an incremental snapshot of it first. That writes to your subscription (and costs storage).
                    </MessageBarBody>
                  </MessageBar>
                  <Checkbox
                    checked={snapshot}
                    onChange={(_, d) => setSnapshot(!!d.checked)}
                    label="Create an incremental snapshot first (writes to your subscription) (--snapshot)"
                  />
                </>
              )}
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || !name.trim() || !duration.trim() || (isDisk && !snapshot)}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                {isDisk ? "Snapshot and open" : "Open"}
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

function PreserveDialog({ name, onClose, onStarted }: { name: string; onClose: () => void; onStarted: (job: Job) => void }) {
  const [to, setTo] = useState("");
  const [create, setCreate] = useState(false);
  const [sha, setSha] = useState(false);
  const [compare, setCompare] = useState(false);
  const [hold, setHold] = useState("");
  const [days, setDays] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onStarted(
        await api.azurePreserve(name, {
          to: to.trim(),
          ...(create ? { create_container: true } : {}),
          ...(sha || compare ? { sha256: true } : {}),
          ...(compare ? { compare: true } : {}),
          ...(hold.trim() ? { legal_hold: hold.trim() } : {}),
          ...(days.trim() ? { retention_days: Number(days.trim()) } : {}),
        }),
      );
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Preserve {name}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                Copies the disk inside Azure, server to server, into a storage container you control
                (<span className="mono">cdexp azure preserve</span>), then checks the copy and writes a chain-of-custody
                record beside it and in the config folder. Your sign-in needs Storage Blob Data Contributor on the
                destination. The copy is stored, and billed, in that account.
              </span>
              <Field label="Destination (ACCOUNT/CONTAINER[/BLOB])" hint="BLOB defaults to the disk name and the time.">
                <Input className="mono" value={to} onChange={(_, d) => setTo(d.value)} placeholder="evidencestore/case42" />
              </Field>
              <Checkbox checked={create} onChange={(_, d) => setCreate(!!d.checked)} label="Create the container if it does not exist" />
              <Checkbox checked={sha} onChange={(_, d) => setSha(!!d.checked)} label="SHA-256 of the whole copy (downloads its written data)" />
              <Checkbox checked={compare} onChange={(_, d) => setCompare(!!d.checked)} label="Also hash the source and require a match (downloads it too)" />
              <Field label="Legal hold tag (optional)" hint="3 to 23 letters and digits; the container then refuses changes and deletions until the hold is cleared.">
                <Input className="mono" value={hold} onChange={(_, d) => setHold(d.value)} />
              </Field>
              <Field label="Retention in days (optional)" hint="An unlocked time-based retention policy on the container. Cloud Disk Explorer never locks it: locking is final.">
                <Input className="mono" value={days} onChange={(_, d) => setDays(d.value.replace(/[^0-9]/g, ""))} />
              </Field>
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button appearance="primary" type="submit" disabled={busy || !/^[^/]+\/[^/]+/.test(to.trim())}>
                Preserve
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

function RenewDialog({ name, onClose, onDone }: { name: string; onClose: () => void; onDone: (expires: number) => void }) {
  const [duration, setDuration] = useState("4h");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onDone((await api.azureRenew(name, duration.trim())).expires);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 480 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Renew {name}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                Grants a new read-only SAS (<span className="mono">cdexp azure renew</span>).
              </span>
              <Field label="SAS lifetime (--duration)">
                <Input className="mono" value={duration} onChange={(_, d) => setDuration(d.value)} />
              </Field>
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button appearance="primary" type="submit" disabled={busy || !duration.trim()}>
                Renew
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

function CloseDialog({
  name,
  opened,
  onClose,
  onDone,
}: {
  name: string;
  opened: AzureOpened;
  onClose: () => void;
  onDone: () => void;
}) {
  const [deleteSnapshot, setDeleteSnapshot] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.azureClose(name, deleteSnapshot);
      onDone();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 520 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Close {name}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                Revokes the SAS on <span className="mono">{azureOpenedName(opened)}</span> and removes {name} from the
                list (<span className="mono">cdexp azure close</span>). The local cache is kept.
              </span>
              <Checkbox
                checked={deleteSnapshot}
                disabled={!opened.created_by_cdexp}
                onChange={(_, d) => setDeleteSnapshot(!!d.checked)}
                label="Also delete the snapshot (--delete-snapshot)"
              />
              {!opened.created_by_cdexp && (
                <span className="tree-hint">Cloud Disk Explorer did not create this snapshot, so it will not delete it.</span>
              )}
              {deleteSnapshot && (
                <MessageBar intent="warning">
                  <MessageBarBody>
                    The snapshot is deleted from your subscription permanently. Evidence it holds is gone unless you have
                    another copy.
                  </MessageBarBody>
                </MessageBar>
              )}
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button appearance="primary" type="submit" disabled={busy} icon={busy ? <Spinner size="tiny" /> : undefined}>
                {deleteSnapshot ? "Close and delete snapshot" : "Close"}
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
