import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type React from "react";
import {
  Button,
  FluentProvider,
  Toast,
  ToastTitle,
  Toaster,
  Tooltip,
  useId,
  useToastController,
  webDarkTheme,
  webLightTheme,
} from "@fluentui/react-components";
import {
  Add24Regular,
  Dismiss16Regular,
  DocumentBulletList24Regular,
  Folder16Regular,
  FolderOpen24Regular,
  HardDrive16Regular,
  HardDriveRegular,
  LockClosedRegular,
} from "@fluentui/react-icons";
import { api, token, type DiskSummary, type Entry, type Job, type ServerInfo } from "./api";
import { ActivitiesPane } from "./ActivitiesPane";
import { AddDiskDialog, ExportDialog, UnlockDialog, type ExportRequest, type UnlockRequest } from "./Dialogs";
import { DiskOverview } from "./DiskOverview";
import { ExplorerTree, type DiskState } from "./ExplorerTree";
import { FolderView, type FolderTabState } from "./FolderView";
import { baseName } from "./format";
import { PropertiesPane, type PropertiesTarget } from "./PropertiesPane";
import { useJobs } from "./useJobs";

type DiskTabState = { id: string; kind: "disk"; disk: string };
type TabState = FolderTabState | DiskTabState;

function useDarkMode() {
  const query = "(prefers-color-scheme: dark)";
  const [dark, setDark] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const listener = (e: MediaQueryListEvent) => setDark(e.matches);
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, []);
  return dark;
}

function Splitter({ direction, onDrag }: { direction: "v" | "h"; onDrag: (delta: number) => void }) {
  const [dragging, setDragging] = useState(false);
  const start = (ev: React.MouseEvent) => {
    ev.preventDefault();
    let last = direction === "v" ? ev.clientX : ev.clientY;
    setDragging(true);
    const move = (e: MouseEvent) => {
      const now = direction === "v" ? e.clientX : e.clientY;
      onDrag(now - last);
      last = now;
    };
    const up = () => {
      setDragging(false);
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };
  return (
    <div
      className={`splitter-${direction}${dragging ? " dragging" : ""}`}
      role="separator"
      aria-orientation={direction === "v" ? "vertical" : "horizontal"}
      onMouseDown={start}
    />
  );
}

const clamp = (value: number, min: number, max: number) => Math.max(min, Math.min(max, value));

export default function App() {
  const dark = useDarkMode();
  // Size it with style, not className: Fluent copies the className onto portal mount nodes, which
  // would turn every portal (toasts, menus) into a full-window overlay.
  return (
    <FluentProvider theme={dark ? webDarkTheme : webLightTheme} style={{ height: "100%" }}>
      {token ? <Explorer /> : <NoToken />}
    </FluentProvider>
  );
}

function NoToken() {
  return (
    <div className="app">
      <div className="empty-state">
        <LockClosedRegular className="big-icon" />
        <div className="card">
          <b style={{ fontSize: "var(--fontSizeBase400)" }}>This page needs its session link</b>
          <span>
            For safety, Cloud Disk Explorer only answers pages opened from the link it creates at startup. Run{" "}
            <span className="mono">cdexp gui</span> again, or use the link printed by{" "}
            <span className="mono">cdexp gui --no-browser</span>.
          </span>
        </div>
      </div>
    </div>
  );
}

function Explorer() {
  const toasterId = useId("toaster");
  const { dispatchToast } = useToastController(toasterId);
  const notify = useCallback(
    (message: string, intent: "success" | "error" | "info" = "info") =>
      dispatchToast(
        <Toast>
          <ToastTitle>{message}</ToastTitle>
        </Toast>,
        { intent, timeout: intent === "error" ? 8000 : 3000 },
      ),
    [dispatchToast],
  );

  const [info, setInfo] = useState<ServerInfo | null>(null);
  const [disks, setDisks] = useState<DiskSummary[] | null>(null);
  const [diskInfo, setDiskInfo] = useState<Record<string, DiskState>>({});
  const [tabs, setTabs] = useState<TabState[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [selection, setSelection] = useState<Record<string, Entry | null>>({});
  const [reloadKey, setReloadKey] = useState(0);
  const [addOpen, setAddOpen] = useState(false);
  const [exportRequest, setExportRequest] = useState<ExportRequest | null>(null);
  const [unlockRequest, setUnlockRequest] = useState<UnlockRequest | null>(null);
  const [explorerWidth, setExplorerWidth] = useState(300);
  const [propsOpen, setPropsOpen] = useState(true);
  const [propsWidth, setPropsWidth] = useState(320);
  const [activitiesOpen, setActivitiesOpen] = useState(true);
  const [activitiesHeight, setActivitiesHeight] = useState(150);
  const nextId = useRef(1);

  const loadDisks = useCallback(async () => {
    try {
      setDisks(await api.disks());
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "error");
      setDisks([]);
    }
  }, [notify]);

  const loadDisk = useCallback(async (name: string, force = false) => {
    setDiskInfo((d) => (force || !(name in d) ? { ...d, [name]: "loading" } : d));
    try {
      // A forced load also makes the server re-read the source URL and volume list (e.g. a CLI unlock).
      const value = await api.disk(name, force);
      setDiskInfo((d) => ({ ...d, [name]: value }));
    } catch (e) {
      setDiskInfo((d) => ({ ...d, [name]: { error: e instanceof Error ? e.message : String(e) } }));
    }
  }, []);

  useEffect(() => {
    loadDisks();
    api.info().then(setInfo, () => undefined);
  }, [loadDisks]);

  const onJobFinished = useCallback(
    (job: Job) => {
      if (job.kind === "index") {
        if (job.disk) loadDisk(job.disk, false);
        setReloadKey((k) => k + 1);
      }
      notify(
        job.status === "done" ? `${job.title}: done` : `${job.title}: ${job.status}. ${job.message}`,
        job.status === "done" ? "success" : job.status === "error" ? "error" : "info",
      );
    },
    [loadDisk, notify],
  );
  const { jobs, refresh: refreshJobs, track } = useJobs(onJobFinished);

  // -- tabs ------------------------------------------------------------------------------------

  const activeTab = tabs.find((t) => t.id === activeId) ?? null;

  const updateTab = (id: string, fn: (t: FolderTabState) => FolderTabState) =>
    setTabs((ts) => ts.map((t) => (t.id === id && t.kind === "folder" ? fn(t) : t)));

  const navigate = (id: string, path: string) =>
    updateTab(id, (t) => (t.path === path ? t : { ...t, path, back: [...t.back, t.path], forward: [] }));

  const goBack = (id: string) =>
    updateTab(id, (t) =>
      t.back.length ? { ...t, path: t.back[t.back.length - 1], back: t.back.slice(0, -1), forward: [t.path, ...t.forward] } : t,
    );

  const goForward = (id: string) =>
    updateTab(id, (t) =>
      t.forward.length ? { ...t, path: t.forward[0], forward: t.forward.slice(1), back: [...t.back, t.path] } : t,
    );

  const openFolder = (disk: string, volume: string, path: string, newTab = false) => {
    if (!(disk in diskInfo)) loadDisk(disk);
    // One tab per volume, like a container tab: reuse it unless a new tab was asked for.
    const existing =
      (!newTab &&
        (activeTab?.kind === "folder" && activeTab.disk === disk && activeTab.volume === volume
          ? activeTab
          : tabs.find((t) => t.kind === "folder" && t.disk === disk && t.volume === volume))) ||
      null;
    if (existing) {
      navigate(existing.id, path);
      setActiveId(existing.id);
      return;
    }
    const tab: FolderTabState = { id: `t${nextId.current++}`, kind: "folder", disk, volume, path, back: [], forward: [] };
    setTabs((ts) => [...ts, tab]);
    setActiveId(tab.id);
  };

  const openDisk = (disk: string) => {
    if (!(disk in diskInfo) || "error" in (diskInfo[disk] as object)) loadDisk(disk, true);
    const existing = tabs.find((t) => t.kind === "disk" && t.disk === disk);
    if (existing) return setActiveId(existing.id);
    const tab: DiskTabState = { id: `t${nextId.current++}`, kind: "disk", disk };
    setTabs((ts) => [...ts, tab]);
    setActiveId(tab.id);
  };

  const closeTab = (id: string) => {
    setTabs((ts) => {
      const index = ts.findIndex((t) => t.id === id);
      const rest = ts.filter((t) => t.id !== id);
      if (id === activeId) setActiveId(rest[Math.min(index, rest.length - 1)]?.id ?? null);
      return rest;
    });
  };

  // Alt+Left / Alt+Right navigate the active tab.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!e.altKey || !activeId) return;
      if (e.key === "ArrowLeft") goBack(activeId);
      else if (e.key === "ArrowRight") goForward(activeId);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  // -- actions ---------------------------------------------------------------------------------

  const buildIndex = async (disk: string, volume: string) => {
    try {
      const volumeInfo = (diskInfo[disk] as { volumes?: { label: string; indexed: boolean }[] })?.volumes?.find(
        (v) => v.label === volume,
      );
      const result = await api.index(disk, volume, !!volumeInfo?.indexed);
      track(result.job);
      if (result.job) notify(`Indexing ${disk} / ${volume}…`, "info");
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const removeDisk = async (name: string) => {
    if (!window.confirm(`Remove "${name}" from the list? The saved URL is deleted; cached data stays.`)) return;
    try {
      await api.removeDisk(name);
      setTabs((ts) => ts.filter((t) => t.disk !== name));
      setDiskInfo(({ [name]: _, ...rest }) => rest);
      loadDisks();
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const requestExport = (tab: FolderTabState, entries: Entry[]) => {
    const folder: Entry = {
      path: tab.path,
      parent_path: null,
      name: baseName(tab.path),
      kind: "dir",
      size: null,
      ref: null,
      deleted: false,
      btime: null,
      mtime: null,
      ctime: null,
      atime: null,
      fn_btime: null,
      fn_mtime: null,
      link: null,
      streams: {},
    };
    setExportRequest({ disk: tab.disk, volume: tab.volume, entries, folder });
  };

  // -- properties ------------------------------------------------------------------------------

  const target: PropertiesTarget = useMemo(() => {
    if (!activeTab) return null;
    const state = diskInfo[activeTab.disk];
    const disk = state && state !== "loading" && !("error" in state) ? state : undefined;
    if (activeTab.kind === "disk") return disk ? { kind: "disk", info: disk } : null;
    const entry = selection[activeTab.id];
    if (!entry) return null;
    return {
      kind: "entry",
      disk: activeTab.disk,
      volume: activeTab.volume,
      entry,
      volumeInfo: disk?.volumes.find((v) => v.label === activeTab.volume),
    };
  }, [activeTab, diskInfo, selection]);

  const activeLocation = activeTab
    ? activeTab.kind === "disk"
      ? { disk: activeTab.disk }
      : { disk: activeTab.disk, volume: activeTab.volume, path: activeTab.path }
    : null;

  const tabTitle = (t: TabState) =>
    t.kind === "disk" ? t.disk : t.path === "/" ? `${t.disk} : ${t.volume}` : baseName(t.path);

  return (
    <div className="app">
      <header className="titlebar">
        <HardDrive16Regular />
        <span className="title">Cloud Disk Explorer</span>
        <span className="subtitle">read-only disk image browser{info ? ` · v${info.version}` : ""}</span>
        <span className="spacer" />
      </header>
      <div className="body">
        <div className="activitybar" role="toolbar" aria-orientation="vertical" aria-label="Views">
          <Tooltip content="Explorer" relationship="label" positioning="after">
            <Button appearance="subtle" className="active" icon={<FolderOpen24Regular />} aria-pressed />
          </Tooltip>
          <Tooltip content="Add disk" relationship="label" positioning="after">
            <Button appearance="subtle" icon={<Add24Regular />} onClick={() => setAddOpen(true)} />
          </Tooltip>
          <Tooltip content={activitiesOpen ? "Hide activities" : "Show activities"} relationship="label" positioning="after">
            <Button
              appearance="subtle"
              icon={<DocumentBulletList24Regular />}
              onClick={() => setActivitiesOpen((o) => !o)}
              aria-pressed={activitiesOpen}
            />
          </Tooltip>
        </div>
        <ExplorerTree
          width={explorerWidth}
          disks={disks}
          diskInfo={diskInfo}
          activeLocation={activeLocation}
          reloadKey={reloadKey}
          onLoadDisk={loadDisk}
          onReloadDisks={() => {
            loadDisks();
            Object.keys(diskInfo).forEach((name) => loadDisk(name, true));
          }}
          onOpenDisk={openDisk}
          onOpenFolder={openFolder}
          onBuildIndex={buildIndex}
          onUnlock={(disk, volume) => setUnlockRequest({ disk, volume })}
          onAddDisk={() => setAddOpen(true)}
          onRemoveDisk={removeDisk}
        />
        <Splitter direction="v" onDrag={(d) => setExplorerWidth((w) => clamp(w + d, 180, 640))} />
        <div className="center">
          <div className="workspace">
            <main className="editor">
              {tabs.length > 0 && (
                <div className="tabstrip" role="tablist" aria-label="Open folders">
                  {tabs.map((t) => (
                    <div key={t.id} className={`tab${t.id === activeId ? " active" : ""}`}>
                      <button
                        className="tab-button"
                        role="tab"
                        aria-selected={t.id === activeId}
                        title={t.kind === "folder" ? `${t.disk} / ${t.volume}: ${t.path}` : t.disk}
                        onClick={() => setActiveId(t.id)}
                        onAuxClick={(e) => e.button === 1 && closeTab(t.id)}
                      >
                        {t.kind === "disk" ? <HardDrive16Regular /> : <Folder16Regular />}
                        <span className="tab-label">{tabTitle(t)}</span>
                      </button>
                      <Button
                        className="tab-close"
                        size="small"
                        appearance="subtle"
                        icon={<Dismiss16Regular />}
                        aria-label={`Close ${tabTitle(t)}`}
                        onClick={() => closeTab(t.id)}
                      />
                    </div>
                  ))}
                </div>
              )}
              {tabs.map((t) => (
                <div
                  key={t.id}
                  role="tabpanel"
                  hidden={t.id !== activeId}
                  style={{ display: t.id === activeId ? "flex" : "none", flexDirection: "column", flex: 1, minHeight: 0 }}
                >
                  {t.kind === "disk" ? (
                    <DiskOverview
                      name={t.disk}
                      state={diskInfo[t.disk]}
                      jobs={jobs}
                      onOpenVolume={(label) => openFolder(t.disk, label, "/")}
                      onBuildIndex={(label) => buildIndex(t.disk, label)}
                      onUnlock={(volume) => setUnlockRequest({ disk: t.disk, volume })}
                      onRetry={() => loadDisk(t.disk, true)}
                    />
                  ) : (
                    <FolderView
                      tab={t}
                      active={t.id === activeId}
                      volumeInfo={(() => {
                        const s = diskInfo[t.disk];
                        return s && s !== "loading" && !("error" in s)
                          ? s.volumes.find((v) => v.label === t.volume)
                          : undefined;
                      })()}
                      jobs={jobs}
                      findLimit={info?.find_limit ?? 5000}
                      propertiesOpen={propsOpen}
                      onToggleProperties={() => setPropsOpen((o) => !o)}
                      onNavigate={(path) => navigate(t.id, path)}
                      onBack={() => goBack(t.id)}
                      onForward={() => goForward(t.id)}
                      onSelect={(entry) => setSelection((s) => ({ ...s, [t.id]: entry }))}
                      onExport={(entries) => requestExport(t, entries)}
                      onBuildIndex={() => buildIndex(t.disk, t.volume)}
                      notify={notify}
                    />
                  )}
                </div>
              ))}
              {tabs.length === 0 && (
                <div className="empty-state">
                  <HardDriveRegular className="big-icon" />
                  <div className="card">
                    <b style={{ fontSize: "var(--fontSizeBase400)" }}>Browse a disk without downloading it</b>
                    <span>
                      {disks && disks.length
                        ? "Pick a disk or volume in the Explorer to open it."
                        : "Add a disk snapshot's read-only SAS URL (or a local image) to get started."}
                    </span>
                    <Button appearance="primary" icon={<Add24Regular />} onClick={() => setAddOpen(true)}>
                      Add disk
                    </Button>
                  </div>
                </div>
              )}
            </main>
            {propsOpen && (
              <>
                <Splitter direction="v" onDrag={(d) => setPropsWidth((w) => clamp(w - d, 220, 720))} />
                <PropertiesPane target={target} width={propsWidth} onClose={() => setPropsOpen(false)} notify={notify} />
              </>
            )}
          </div>
          {activitiesOpen && (
            <Splitter direction="h" onDrag={(d) => setActivitiesHeight((h) => clamp(h - d, 80, 600))} />
          )}
          <ActivitiesPane
            jobs={jobs}
            open={activitiesOpen}
            height={activitiesHeight}
            onToggle={() => setActivitiesOpen((o) => !o)}
            onChanged={refreshJobs}
            notify={notify}
          />
        </div>
      </div>
      <AddDiskDialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        onAdded={(disk) => {
          setAddOpen(false);
          notify(`Added ${disk.name}: ${disk.description}`, "success");
          setDiskInfo(({ [disk.name]: _, ...rest }) => rest); // a replaced URL is reopened
          loadDisks();
        }}
      />
      <ExportDialog
        request={exportRequest}
        home={info?.home ?? "~"}
        onClose={() => setExportRequest(null)}
        onStarted={(job) => {
          setExportRequest(null);
          setActivitiesOpen(true);
          track(job);
          notify("Export started; see Activities", "info");
        }}
      />
      <UnlockDialog
        request={unlockRequest}
        onClose={() => setUnlockRequest(null)}
        onUnlocked={(request, result) => {
          setUnlockRequest(null);
          notify(
            `Unlocked ${request.disk} / ${request.volume.label}: ${result.fs_type ? `${result.fs_type} inside` : "no recognized filesystem inside"}. Key saved.`,
            "success",
          );
          loadDisk(request.disk, true);
          setReloadKey((k) => k + 1);
        }}
      />
      <Toaster toasterId={toasterId} position="bottom-end" />
    </div>
  );
}
