// The Google Cloud view: `cdexp gcp projects`, `disks`, `open`, `preserve` and `close`, through gcloud's sign-in. Google
// Cloud has no API that reads snapshot data, so opening starts a reader VM (see docs/design/gcp.md).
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
import { ArrowClockwise20Regular, Delete16Regular, Open16Regular, ShieldCheckmark16Regular } from "@fluentui/react-icons";
import { api, ApiError, type GcpLeftover, type GcpOpened, type GcpProject, type GcpResource, type Job } from "./api";
import { matchesSearch } from "./format";
import { ResourceSearch } from "./ResourceSearch";

type Dialogs = { kind: "open"; resource: GcpResource } | { kind: "close"; name: string; opened: GcpOpened } | { kind: "preserve"; name: string; opened: GcpOpened } | null;

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

// The project last chosen in this browser; the panel opens on it rather than on gcloud's default.
const PROJECT_KEY = "cdexp.gcp.project";
const remembered = () => {
  try {
    return localStorage.getItem(PROJECT_KEY);
  } catch {
    return null;
  }
};
const remember = (id: string) => {
  try {
    localStorage.setItem(PROJECT_KEY, id);
  } catch {
    /* storage blocked: the panel opens on gcloud's default next time */
  }
};

/** Whose key, in a row's words: Google gives a supplied key back to no one, so the two open differently. */
const keyName = (kind: GcpResource["customer_key"]) =>
  kind === "managed" ? "customer-managed key" : kind === "supplied" ? "customer-supplied key" : "customer's key, kind not known";
const warningId = (r: GcpResource) => `gcp-warn-${r.kind}-${r.zone}-${r.name}`;

export function GcpPanel({
  width,
  jobs,
  onStarted,
  notify,
  onDisksChanged,
}: {
  width: number;
  jobs: Job[];
  onStarted: (job: Job) => void;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
  /** The saved disks changed (a cleanup forgets the disks it deleted): the app lists them again. */
  onDisksChanged?: () => void;
}) {
  const [projects, setProjects] = useState<GcpProject[] | null>(null);
  const [project, setProject] = useState("");
  const [resources, setResources] = useState<GcpResource[] | null>(null);
  const [leftovers, setLeftovers] = useState<GcpLeftover[]>([]);
  const [cleaning, setCleaning] = useState(false);
  const [opened, setOpened] = useState<Record<string, GcpOpened> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [dialog, setDialog] = useState<Dialogs>(null);
  const [search, setSearch] = useState("");

  const loadOpened = useCallback(async () => {
    try {
      setOpened(await api.gcpOpened());
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  // Whether the project's disks could be listed; false when Compute Engine is not enabled in it.
  const loadResources = useCallback(async (id: string, quiet = false) => {
    if (!id) return true;
    setLoading(true);
    setResources(null);
    setLeftovers([]);       // never the previous project's beside this one, after a failed listing (D-819)
    setNote(null);
    try {
      setResources((await api.gcpResources(id)).resources);
      setLeftovers(await api.gcpLeftovers(id));
      setError(null);
      return true;
    } catch (e) {
      const disabled = e instanceof ApiError && e.code === "compute_disabled";
      if (!(quiet && disabled)) setError(errorText(e));
      return !disabled;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Open on the project last chosen here, else gcloud's default, else the first listed, passing over projects
    // without Compute Engine (a default project often has none) and saying so.
    api.gcpProjects().then(
      async ({ projects: list, default: chosen }) => {
        setProjects(list);
        const known = new Set(list.map((p) => p.id));
        const last = remembered();
        const order = [...new Set([last && known.has(last) ? last : "", chosen ?? "", ...list.map((p) => p.id)])].filter(Boolean);
        const skipped: string[] = [];
        for (const id of order) {
          setProject(id);
          if (await loadResources(id, id !== order[order.length - 1])) break;
          skipped.push(id);
        }
        if (skipped.length && skipped.length < order.length)
          setNote(`Compute Engine is not enabled in ${skipped.join(", ")}, so this shows the next project that has it.`);
      },
      (e) => {
        setProjects([]);
        setError(errorText(e));
      },
    );
    loadOpened();
  }, [loadResources, loadOpened]);

  // An open or close job finishing changes what is opened and saved.
  const running = jobs.filter((j) => j.kind === "gcp" && j.status === "running").length;
  useEffect(() => {
    if (running === 0) {
      loadOpened();
      if (project) loadResources(project);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running, loadOpened]);

  const found = (resources ?? []).filter((r) => matchesSearch(r.name, search));
  const groups = new Map<string, GcpResource[]>();
  for (const r of found) {
    const key = r.instance ? `VM instance ${r.instance}` : "";
    groups.set(key, [...(groups.get(key) ?? []), r]);
  }

  return (
    <nav className="sidebar azure-panel gcp-panel" style={{ width }} aria-label="Google Cloud">
      <div className="pane-header">
        Google Cloud
        <span className="spacer" />
        <Tooltip content="Refresh" relationship="label">
          <Button
            size="small"
            appearance="subtle"
            icon={<ArrowClockwise20Regular />}
            onClick={() => {
              loadResources(project);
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
        {note && (
          <div className="azure-section">
            <MessageBar intent="info">
              <MessageBarBody>{note}</MessageBarBody>
            </MessageBar>
          </div>
        )}
        <div className="azure-section">
          <b>Opened (reader VMs running)</b>
          {opened === null ? (
            <Spinner size="extra-tiny" />
          ) : Object.keys(opened).length === 0 ? (
            <span className="tree-hint">Nothing opened with gcp open.</span>
          ) : (
            Object.entries(opened).map(([name, o]) => (
              <div className="azure-row" key={name}>
                <span className="name">{name}</span>
                <span className="meta">
                  {o.snapshot} · {o.project} · {o.zone} · {o.vm}
                  {o.device && o.device !== "evidence" ? ` (${o.device}, shared)` : ""}
                  {o.spot ? " · Spot" : ""}
                  {o.expires ? ` · Google deletes the VM at ${new Date(o.expires * 1000).toLocaleString()}` : ""}
                  {o.created_by_cdexp ? " · snapshot made by Cloud Disk Explorer" : ""}
                </span>
                <span className="actions">
                  <Button size="small" icon={<ShieldCheckmark16Regular />} onClick={() => setDialog({ kind: "preserve", name, opened: o })}>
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
        {leftovers.length > 0 && (
          <div className="azure-section">
            <MessageBar intent="warning">
              <MessageBarBody>
                {leftovers.length} reader disk(s) ({leftovers.reduce((n, d) => n + d.sizeGb, 0)} GB) are no longer attached to a
                reader: Google deleted the reader at its time limit, and the disk is still billed. They are copies made from
                snapshots; the snapshots stay.
              </MessageBarBody>
            </MessageBar>
            {leftovers.map((d) => (
              <span key={d.name} className="tree-hint mono">
                {d.name} · {d.zone} · {d.sizeGb} GB{d.made_here ? "" : ` · not deleted here: ${d.why}`}
              </span>
            ))}
            <Button
              size="small"
              icon={cleaning ? <Spinner size="tiny" /> : <Delete16Regular />}
              disabled={cleaning || !leftovers.some((d) => d.made_here)}
              onClick={async () => {
                setCleaning(true);
                try {
                  const { deleted } = await api.gcpCleanup(project);
                  notify(`Deleted ${deleted.length} leftover reader disk(s)`, "success");
                  loadOpened();
                  loadResources(project);
                  onDisksChanged?.();     // the cleanup forgot the deleted disks' saved names too (D-819)
                } catch (e) {
                  setError(errorText(e));
                } finally {
                  setCleaning(false);
                }
              }}
            >
              Delete leftover disks (gcp cleanup --yes)
            </Button>
          </div>
        )}
        <div className="azure-section">
          <Field label="Project (--project)">
            <Dropdown
              size="small"
              placeholder={projects === null ? "Loading…" : "No projects"}
              disabled={!projects?.length}
              selectedOptions={project ? [project] : []}
              value={project}
              onOptionSelect={(_, d) => {
                const id = d.optionValue ?? "";
                setProject(id);
                remember(id);
                loadResources(id);
              }}
            >
              {(projects ?? []).map((p) => (
                <Option key={p.id} value={p.id} text={p.id}>
                  {p.name && p.name !== p.id ? `${p.id} (${p.name})` : p.id}
                </Option>
              ))}
            </Dropdown>
          </Field>
          <b>Disks and snapshots</b>
          {loading && <Spinner size="extra-tiny" label="Listing…" labelPosition="after" />}
          {resources?.length === 0 && <span className="tree-hint">None in this project.</span>}
          {!!resources?.length && (
            <ResourceSearch value={search} onChange={setSearch} shown={found.length} total={resources.length} noun="disks and snapshots" />
          )}
          {[...groups.entries()]
            .sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)))
            .map(([group, list]) => (
              <div key={group || "-"}>
                <span className="tree-hint">{group || "Not attached to a VM"}</span>
                {list.map((r) => (
                  <div className="azure-row" key={`${r.kind}/${r.name}`}>
                    <span className="name">{r.name}</span>
                    <span className="meta">
                      {r.kind} · {r.zone ?? "global"} · {r.sizeGb} GB · {r.state ?? "-"}
                      {r.encrypted ? ` · ${keyName(r.customer_key)}` : ""}
                      {r.kind === "snapshot" && r.source ? ` · from ${r.source}` : ""}
                    </span>
                    <span className="actions">
                      <Button
                        size="small"
                        icon={<Open16Regular />}
                        disabled={r.kind === "snapshot" && r.state !== "READY"}
                        aria-describedby={r.warning ? warningId(r) : undefined}
                        onClick={() => setDialog({ kind: "open", resource: r })}
                      >
                        Open…
                      </Button>
                    </span>
                    {r.warning && (
                      <span className="warn" id={warningId(r)}>
                        <span aria-hidden="true">⚠ </span>
                        {r.warning}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            ))}
        </div>
      </div>
      {dialog?.kind === "open" && (
        <OpenDialog
          resource={dialog.resource}
          project={project}
          onClose={() => setDialog(null)}
          onStarted={(job) => {
            setDialog(null);
            onStarted(job);
            notify(`Opening ${dialog.resource.name}: starting a reader VM; see Activities`, "info");
          }}
        />
      )}
      {dialog?.kind === "preserve" && (
        <PreserveDialog
          name={dialog.name}
          opened={dialog.opened}
          onClose={() => setDialog(null)}
          onStarted={(job) => {
            setDialog(null);
            onStarted(job);
            notify(`Preserving ${dialog.name}; see Activities`, "info");
          }}
        />
      )}
      {dialog?.kind === "close" && (
        <CloseDialog
          name={dialog.name}
          opened={dialog.opened}
          onClose={() => setDialog(null)}
          onStarted={(job) => {
            setDialog(null);
            onStarted(job);
            notify(`Closing ${dialog.name}; see Activities`, "info");
          }}
        />
      )}
    </nav>
  );
}

function OpenDialog({
  resource,
  project,
  onClose,
  onStarted,
}: {
  resource: GcpResource;
  project: string;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const [name, setName] = useState(resource.name.slice(0, 60));
  const [zone, setZone] = useState("");
  const [hours, setHours] = useState("8");
  const [spot, setSpot] = useState(false);
  const [newReader, setNewReader] = useState(false);
  const [snapshot, setSnapshot] = useState(false);
  const hoursValue = Number(hours);
  const hoursProblem = !(hoursValue >= 0.17 && hoursValue <= 168) ? "Between 0.17 (10 minutes) and 168 (7 days)." : null;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isDisk = resource.kind === "disk";

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onStarted(
        await api.gcpOpen({
          target: resource.name,
          name: name.trim(),
          snapshot,
          project,
          zone: zone.trim() || undefined,
          hours: hoursValue,
          spot,
          new_reader: newReader,
        }),
      );
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 580 }}>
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
                Google Cloud cannot read a snapshot directly. This makes a disk from the {isDisk ? "disk's new snapshot" : "snapshot"},
                attaches it <b>read-only</b> to a small reader VM (no external IP, no service account), and reads it through an
                IAP tunnel, as <span className="mono">cdexp gcp open</span> does.
              </span>
              <MessageBar intent="warning">
                <MessageBarBody>
                  This writes to project {project}: a disk and an e2-small VM, which cost money until you close it, and a firewall
                  rule that lets IAP reach the reader. Starting takes about a minute; a reader you already run in the zone is
                  reused (about 30 seconds). Google deletes a new reader VM after the hours below; its disk then stays (billed)
                  until you close it or delete leftovers.
                </MessageBarBody>
              </MessageBar>
              <Field label="Name" required hint="The name the disk gets in the Explorer and in cdexp commands.">
                <Input value={name} onChange={(_, d) => setName(d.value)} maxLength={100} />
              </Field>
              <Field label="Zone (--zone)" hint={`Empty: ${resource.zone ?? "the source disk's zone"}.`}>
                <Input className="mono" value={zone} placeholder={resource.zone ?? ""} onChange={(_, d) => setZone(d.value)} />
              </Field>
              <Field label="Delete the reader VM after (hours) (--hours)" validationMessage={hoursProblem ?? undefined}>
                <Input className="mono" value={hours} onChange={(_, d) => setHours(d.value)} />
              </Field>
              <Checkbox
                checked={spot}
                onChange={(_, d) => setSpot(!!d.checked)}
                label="Spot VM: 60-91% cheaper, but Google may reclaim it at any time (--spot)"
              />
              <Checkbox
                checked={newReader}
                onChange={(_, d) => setNewReader(!!d.checked)}
                label="Start a new reader even if one is running in this zone (--new-reader)"
              />
              {isDisk && (
                <Checkbox
                  checked={snapshot}
                  onChange={(_, d) => setSnapshot(!!d.checked)}
                  label="This is a disk: create a snapshot of it first (writes to your project) (--snapshot)"
                />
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
                disabled={busy || !name.trim() || (isDisk && !snapshot) || !!hoursProblem}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                {isDisk ? "Snapshot and open" : "Start reader and open"}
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
  onStarted,
}: {
  name: string;
  opened: GcpOpened;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const [deleteSnapshot, setDeleteSnapshot] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onStarted(await api.gcpClose(name, deleteSnapshot));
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
                Deletes the reader VM <span className="mono">{opened.vm}</span> and the disk made from{" "}
                <span className="mono">{opened.snapshot}</span>, and removes {name} from the list (
                <span className="mono">cdexp gcp close</span>). The local cache is kept.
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
                    The snapshot is deleted from your project permanently. Evidence it holds is gone unless you have another copy.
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

function PreserveDialog({ name, opened, onClose, onStarted }: { name: string; opened: GcpOpened; onClose: () => void; onStarted: (job: Job) => void }) {
  const [project, setProject] = useState("");
  const [snapshot, setSnapshot] = useState("");
  const [location, setLocation] = useState("");
  const [sha, setSha] = useState(false);
  const [compare, setCompare] = useState(false);
  const [resume, setResume] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onStarted(
        await api.gcpPreserve(name, {
          to_project: project.trim(),
          ...(snapshot.trim() ? { snapshot_name: snapshot.trim() } : {}),
          ...(location.trim() ? { storage_location: location.trim() } : {}),
          ...(sha || compare ? { sha256: true } : {}),
          ...(compare ? { compare: true } : {}),
          ...(resume ? { resume: true } : {}),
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
                Makes a snapshot of {opened.snapshot} in an evidence project: a temporary disk from it, a snapshot of that
                disk, then the disk deleted (Google has no snapshot copy). Then it checks the copy and writes a
                chain-of-custody record in the config folder (<span className="mono">cdexp gcp preserve</span>). Google
                has no snapshot lock: protect the copy with the evidence project&apos;s permissions.
              </span>
              <Field label="Evidence project" hint="Your sign-in needs to create disks and snapshots there and to use the source snapshot.">
                <Input className="mono" value={project} onChange={(_, d) => setProject(d.value)} placeholder="contoso-evidence" />
              </Field>
              <Field label="Name of the copy (optional)" hint="Default: cdexp-preserved-SNAPSHOT-TIME. Needed again to resume.">
                <Input className="mono" value={snapshot} onChange={(_, d) => setSnapshot(d.value)} />
              </Field>
              <Field label="Storage location (optional)" hint="A region or multi-region, for example us; default: Google's choice.">
                <Input className="mono" value={location} onChange={(_, d) => setLocation(d.value)} />
              </Field>
              <Checkbox checked={sha} onChange={(_, d) => setSha(!!d.checked)} label="SHA-256 of the copy (reads it through a reader VM, closed afterwards; costs VM time)" />
              <Checkbox checked={compare} onChange={(_, d) => setCompare(!!d.checked)} label="Also read the source through this name's reader and require a match" />
              <Checkbox checked={resume} onChange={(_, d) => setResume(!!d.checked)} label="Resume: verify a copy an earlier run made (same name; with the source comparison)" />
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
              <Button appearance="primary" type="submit" disabled={busy || !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(project.trim())}>
                Preserve
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
