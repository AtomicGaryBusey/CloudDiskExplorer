// The AWS view: `cdexp aws accounts`, `disks`, `open`, `preserve` and `close`, through the AWS CLI's sign-in (a profile).
import { useCallback, useEffect, useState } from "react";
import {
  Button,
  Checkbox,
  Combobox,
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
  Option,
  Spinner,
  Tooltip,
} from "@fluentui/react-components";
import { ArrowClockwise20Regular, Delete16Regular, Open16Regular, ShieldCheckmark16Regular } from "@fluentui/react-icons";
import { api, type AwsIdentity, type AwsOpened, type AwsResource, type Job } from "./api";
import { matchesSearch } from "./format";
import { ResourceSearch } from "./ResourceSearch";

type Dialogs = { kind: "open"; resource: AwsResource } | { kind: "close"; name: string; opened: AwsOpened } | { kind: "preserve"; name: string; opened: AwsOpened } | null;

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function AwsPanel({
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
  const [profiles, setProfiles] = useState<string[] | null>(null);
  const [profile, setProfile] = useState("");
  const [region, setRegion] = useState("");
  const [identity, setIdentity] = useState<AwsIdentity | null>(null);
  const [listedRegion, setListedRegion] = useState<string | null>(null);
  const [resources, setResources] = useState<AwsResource[] | null>(null);
  const [opened, setOpened] = useState<Record<string, AwsOpened> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [dialog, setDialog] = useState<Dialogs>(null);
  const [search, setSearch] = useState("");

  const loadOpened = useCallback(async () => {
    try {
      setOpened(await api.awsOpened());
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  const load = useCallback(async (p: string, r: string) => {
    setLoading(true);
    setResources(null);
    setIdentity(null);
    setListedRegion(null);  // a failed load names no region from the one before (D-819)
    try {
      const me = await api.awsIdentity(p, r);
      setIdentity(me);
      const listing = await api.awsResources(p, r);
      setListedRegion(listing.region);
      setResources(listing.resources);
      setError(null);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    api.awsProfiles().then(
      ({ profiles: list, default: chosen }) => {
        setProfiles(list);
        const first = chosen ?? (list.includes("default") ? "default" : list[0] ?? "");
        setProfile(first);
        load(first, "");
      },
      (e) => {
        setProfiles([]);
        setError(errorText(e));
      },
    );
    loadOpened();
  }, [load, loadOpened]);

  // An open job finishing changes what is opened and saved.
  const running = jobs.filter((j) => j.kind === "aws" && j.status === "running").length;
  useEffect(() => {
    if (running === 0) loadOpened();
  }, [running, loadOpened]);

  // what the list shows of each: its Name tag and its ID, so either can be searched for
  const label = (r: AwsResource) => (r.name ? `${r.name} (${r.id})` : r.id);
  const found = (resources ?? []).filter((r) => matchesSearch(label(r), search));
  const instances = new Map<string, AwsResource[]>();
  for (const r of found) {
    const key = r.instance ? `${r.instance}${r.instance_name ? ` (${r.instance_name})` : ""}` : "";
    instances.set(key, [...(instances.get(key) ?? []), r]);
  }

  return (
    <nav className="sidebar azure-panel aws-panel" style={{ width }} aria-label="AWS">
      <div className="pane-header">
        AWS
        <span className="spacer" />
        <Tooltip content="Refresh" relationship="label">
          <Button
            size="small"
            appearance="subtle"
            icon={<ArrowClockwise20Regular />}
            onClick={() => {
              load(profile, region);
              loadOpened();
            }}
          />
        </Tooltip>
      </div>
      <div className="tree-scroll">
        {error && (
          <div className="azure-section">
            <MessageBar intent="error">
              <MessageBarBody>
                {error}
                {/credentials|sign in/i.test(error) && (
                  <>
                    {" "}
                    Sign in with <span className="mono">aws login --profile {profile || "PROFILE"}</span> in a terminal, then
                    refresh.
                  </>
                )}
              </MessageBarBody>
            </MessageBar>
          </div>
        )}
        <div className="azure-section">
          <b>Opened</b>
          {opened === null ? (
            <Spinner size="extra-tiny" />
          ) : Object.keys(opened).length === 0 ? (
            <span className="tree-hint">Nothing opened with aws open.</span>
          ) : (
            Object.entries(opened).map(([name, o]) => (
              <div className="azure-row" key={name}>
                <span className="name">{name}</span>
                <span className="meta">
                  {o.snapshot} · {o.region}
                  {o.profile ? ` · profile ${o.profile}` : ""}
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
        <div className="azure-section">
          <form
            style={{ display: "flex", flexDirection: "column", gap: 8 }}
            onSubmit={(e) => {
              e.preventDefault();
              load(profile, region.trim());
            }}
          >
            <Field label="Profile (--profile)" hint="An AWS CLI profile; sign in with aws login or aws sso login.">
              <Combobox
                size="small"
                freeform
                placeholder={profiles === null ? "Loading…" : "default chain"}
                value={profile}
                selectedOptions={profile ? [profile] : []}
                onChange={(e) => setProfile((e.target as HTMLInputElement).value)}
                onOptionSelect={(_, d) => {
                  const p = d.optionValue ?? "";
                  setProfile(p);
                  load(p, region.trim());
                }}
              >
                {(profiles ?? []).map((p) => (
                  <Option key={p} value={p}>
                    {p}
                  </Option>
                ))}
              </Combobox>
            </Field>
            <Field label="Region (--region)" hint="Empty: the profile's region.">
              <Input size="small" className="mono" value={region} placeholder={listedRegion ?? ""} onChange={(_, d) => setRegion(d.value)} />
            </Field>
            <Button size="small" type="submit" disabled={loading}>
              List
            </Button>
          </form>
          {identity && (
            <span className="tree-hint">
              Account {identity.account} · {listedRegion ?? identity.region ?? "-"}
            </span>
          )}
          <b>Volumes and snapshots</b>
          {loading && <Spinner size="extra-tiny" label="Listing…" labelPosition="after" />}
          {resources?.length === 0 && <span className="tree-hint">None in this region.</span>}
          {!!resources?.length && (
            <ResourceSearch value={search} onChange={setSearch} shown={found.length} total={resources.length} noun="volumes and snapshots" />
          )}
          {[...instances.entries()]
            .sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)))
            .map(([instance, list]) => (
              <div key={instance || "-"}>
                <span className="tree-hint">{instance ? `Instance ${instance}` : "Not attached to an instance"}</span>
                {list.map((r) => (
                  <div className="azure-row" key={r.id}>
                    <span className="name">{label(r)}</span>
                    <span className="meta">
                      {r.kind} · {r.sizeGb} GiB · {r.state}
                      {r.encrypted ? " · encrypted" : ""}
                      {r.shared ? ` · shared by ${r.owner ?? "another account"}` : ""}
                      {r.kind === "snapshot" && r.volume ? ` · from ${r.volume}` : ""}
                      {r.kind === "snapshot" && r.started ? ` · ${new Date(r.started).toLocaleString()}` : ""}
                    </span>
                    <span className="actions">
                      <Button
                        size="small"
                        icon={<Open16Regular />}
                        disabled={r.kind === "snapshot" && r.state !== "completed"}
                        aria-describedby={r.warning ? `aws-warn-${r.id}` : undefined}
                        onClick={() => setDialog({ kind: "open", resource: r })}
                      >
                        Open…
                      </Button>
                    </span>
                    {r.warning && (
                      <span className="warn" id={`aws-warn-${r.id}`}>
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
          profile={profile}
          region={listedRegion ?? region}
          onClose={() => setDialog(null)}
          onStarted={(job) => {
            setDialog(null);
            onStarted(job);
            notify(`Opening ${dialog.resource.name ?? dialog.resource.id}; see Activities`, "info");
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
          onDone={() => {
            setDialog(null);
            notify(`Closed ${dialog.name}`, "success");
            loadOpened();
            load(profile, region.trim());
            onChanged();
          }}
        />
      )}
    </nav>
  );
}

function OpenDialog({
  resource,
  profile,
  region,
  onClose,
  onStarted,
}: {
  resource: AwsResource;
  profile: string;
  region: string;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const [name, setName] = useState((resource.name ?? resource.id).replace(/[^\w.-]+/g, "-").slice(0, 60));
  const [snapshot, setSnapshot] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isVolume = resource.kind === "volume";

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onStarted(
        await api.awsOpen({
          target: resource.id,
          name: name.trim(),
          snapshot,
          region: region || undefined,
          profile: profile || undefined,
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
      <DialogSurface style={{ maxWidth: 560 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Open {resource.name ?? resource.id}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                Saves the {isVolume ? "volume's new snapshot" : "snapshot"} under a short name, read block by block with the EBS
                direct APIs, as <span className="mono">cdexp aws open</span> does.
              </span>
              <Field label="Name" required hint="The name the disk gets in the Explorer and in cdexp commands.">
                <Input value={name} onChange={(_, d) => setName(d.value)} maxLength={100} />
              </Field>
              {isVolume && (
                <>
                  <MessageBar intent="warning">
                    <MessageBarBody>
                      This is a volume. Cloud Disk Explorer reads snapshots only, so the volume itself is never touched: it must
                      create a snapshot of it first. That writes to your AWS account (and costs storage). Snapshotting a large
                      volume takes minutes.
                    </MessageBarBody>
                  </MessageBar>
                  <Checkbox
                    checked={snapshot}
                    onChange={(_, d) => setSnapshot(!!d.checked)}
                    label="Create a snapshot first (writes to your AWS account) (--snapshot)"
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
                disabled={busy || !name.trim() || (isVolume && !snapshot)}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                {isVolume ? "Snapshot and open" : "Open"}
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
  opened: AwsOpened;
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
      await api.awsClose(name, deleteSnapshot);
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
                Removes {name} (<span className="mono">{opened.snapshot}</span>) from the list (
                <span className="mono">cdexp aws close</span>). The local cache is kept.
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
                    The snapshot is deleted from your AWS account permanently. Evidence it holds is gone unless you have another
                    copy.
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

function PreserveDialog({ name, opened, onClose, onStarted }: { name: string; opened: AwsOpened; onClose: () => void; onStarted: (job: Job) => void }) {
  const [region, setRegion] = useState("");
  const [kms, setKms] = useState("");
  const [days, setDays] = useState("");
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
        await api.awsPreserve(name, {
          ...(region.trim() ? { to_region: region.trim() } : {}),
          ...(kms.trim() ? { kms_key: kms.trim() } : {}),
          ...(days.trim() ? { lock_days: Number(days.trim()) } : {}),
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
                Copies {opened.snapshot} inside AWS (CopySnapshot, in the same account), then checks the copy through the
                EBS direct APIs and writes a chain-of-custody record in the config folder
                (<span className="mono">cdexp aws preserve</span>). The copy is tagged, and billed, like any snapshot.
              </span>
              <Field label="Region for the copy (optional)" hint={`Default: ${opened.region}, the snapshot's own.`}>
                <Input className="mono" value={region} onChange={(_, d) => setRegion(d.value)} placeholder={opened.region} />
              </Field>
              <Field label="KMS key (optional)" hint="Encrypt the copy with this key (ID, ARN or alias).">
                <Input className="mono" value={kms} onChange={(_, d) => setKms(d.value)} />
              </Field>
              <Field
                label="Lock in governance mode for N days (optional)"
                hint="Set once the copy verifies. Users with the IAM permission can still remove it; compliance mode, which nobody can undo, is never set."
              >
                <Input className="mono" value={days} onChange={(_, d) => setDays(d.value.replace(/[^0-9]/g, ""))} />
              </Field>
              <Checkbox checked={sha} onChange={(_, d) => setSha(!!d.checked)} label="SHA-256 of the whole copy (reads its written blocks)" />
              <Checkbox checked={compare} onChange={(_, d) => setCompare(!!d.checked)} label="Also hash the source and require a match (reads it too)" />
              <Checkbox checked={resume} onChange={(_, d) => setResume(!!d.checked)} label="Resume: wait for and verify a copy an earlier run started (with the source comparison)" />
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
              <Button appearance="primary" type="submit" disabled={busy}>
                Preserve
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
