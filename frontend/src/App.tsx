import { PanelBoundary } from "./ErrorBoundary";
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
  Beaker16Regular,
  Cloud24Regular,
  CloudCube24Regular,
  CloudDesktop24Regular,
  Dismiss16Regular,
  DocumentBulletList24Regular,
  Folder16Regular,
  FolderOpen24Regular,
  HardDrive16Regular,
  Info16Regular,
  HardDriveRegular,
  Notepad16Regular,
  Settings16Regular,
  LockClosedRegular,
} from "@fluentui/react-icons";
import { api, ApiError, setKnownBadAsk, token, type KnownBadFile, type AnalysisKind, type CaseStatus, type DiskSummary, type Entry, type Job, type ServerInfo, type VolumeInfo } from "./api";
import { ANALYSIS_TITLES, AnalysisDialog, type AnalysisRequest } from "./AnalysisDialogs";
import { AboutDialog } from "./AboutDialog";
import { KnownBadDialog, SettingsDialog } from "./SettingsDialogs";
import { AzurePanel } from "./AzurePanel";
import { AwsPanel } from "./AwsPanel";
import { GcpPanel } from "./GcpPanel";
import { ResultsView, type ResultsTabState } from "./ResultsView";
import { ActivitiesPane } from "./ActivitiesPane";
import { BookmarkDialog, NotesDialog, type BookmarkRequest } from "./CaseDialogs";
import { CaseMenu } from "./CaseManage";
import { AddDiskDialog, ExportDialog, UnlockDialog, type ExportRequest, type UnlockRequest } from "./Dialogs";
import { DiskOverview } from "./DiskOverview";
import { ExplorerTree, innerLabel, type DiskState } from "./ExplorerTree";
import { FolderView, type FolderTabState } from "./FolderView";
import { baseName, printable } from "./format";
import { ProductIcon } from "./ProductIcon";
import { PropertiesPane, type PropertiesTarget } from "./PropertiesPane";
import { SourceChanged } from "./SourceChanged";
import { useJobs } from "./useJobs";

type DiskTabState = { id: string; kind: "disk"; disk: string };
type TabState = FolderTabState | DiskTabState | ResultsTabState;

function useMedia(query: string, before?: (matches: boolean) => void) {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const listener = (e: MediaQueryListEvent) => {
      before?.(e.matches);
      setMatches(e.matches);
    };
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return matches;
}

// Narrower than the three panes need side by side (.app's least width in styles.css): one pane at a time, so that
// nothing but a table scrolls sideways (WCAG 1.4.10; 400% zoom of a 1280-pixel window is 320).
const NARROW = "(max-width: 999.98px)";
type Pane = "explorer" | "editor" | "props" | "activities";
const PANE_PARTS: Record<Pane, string> = {
  explorer: ".sidebar, .activitybar",
  editor: ".editor",
  props: ".properties",
  activities: ".activities",
};
const paneOf = (element: Element | null) =>
  (Object.keys(PANE_PARTS) as Pane[]).find((pane) => element?.closest(PANE_PARTS[pane]));

/** Puts the focus in the pane now shown, unless it is there already: on the tree or the file list, else on the pane.
 *  Returns the pane when it stood in for a list that is not there yet. */
function focusPane(pane: Pane): HTMLElement | undefined {
  const now = document.activeElement;
  if (now && now !== document.body && now.getClientRects().length
      && (paneOf(now) === pane || (!paneOf(now) && !now.closest(".panebar, [role=separator]"))))
    return;   // there already, or in a dialog or menu (outside every pane), whose focus is its own
  const wanted = document.querySelector<HTMLElement>(PANE_FIRST[pane]);
  const target = wanted ?? document.querySelector<HTMLElement>(PANE_PARTS[pane].split(",")[0]);
  if (!target) return;
  if (!target.hasAttribute("tabindex")) target.tabIndex = -1;
  target.focus();
  return wanted ? undefined : target;
}
const PANE_FIRST: Record<Pane, string> = {
  explorer: '.sidebar [role="treeitem"][tabindex="0"]',
  editor: '.editor [role="tabpanel"]:not([hidden]) [role="grid"]',
  props: ".properties",
  activities: ".activities",
};

// An id may hold no space where aria-owns and the like name it, and a disk's name may
const tabDomId = (id: string) => `tab-${encodeURIComponent(id)}`;

function Splitter({ direction, onDrag, label, value, min, max }: {
  direction: "v" | "h";
  onDrag: (delta: number) => void;
  label: string;
  value: number;
  min: number;
  max: number;
}) {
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
      aria-label={label}
      aria-valuenow={value}
      aria-valuemin={min}
      aria-valuemax={max}
      tabIndex={0}
      onMouseDown={start}
      onKeyDown={(e) => {
        const by = (direction === "v" ? { ArrowLeft: -16, ArrowRight: 16 } : { ArrowUp: -16, ArrowDown: 16 }) as Record<string, number>;
        if (!(e.key in by) || e.altKey || e.ctrlKey || e.metaKey) return;
        e.preventDefault();
        onDrag(by[e.key]);
      }}
    />
  );
}

const clamp = (value: number, min: number, max: number) => Math.max(min, Math.min(max, value));

export default function App() {
  const dark = useMedia("(prefers-color-scheme: dark)");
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
          <ToastTitle>{printable(message)}</ToastTitle>
        </Toast>,
        { intent, timeout: intent === "error" ? 8000 : 3000 },
      ),
    [dispatchToast],
  );

  const [info, setInfo] = useState<ServerInfo | null>(null);
  // Whether a case is open: opened or closed in a terminal while the GUI runs, so asked again now and then.
  const [caseStatus, setCaseStatus] = useState<CaseStatus | null>(null);
  const [bookmark, setBookmark] = useState<BookmarkRequest | null>(null);
  const [notesOpen, setNotesOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  // A download of a file a hash-set job matched to a known-bad set waits for this question's answer (api.startDownload)
  const [knownBad, setKnownBad] = useState<{ entry: KnownBadFile; message: string; answer: (yes: boolean) => void } | null>(null);
  useEffect(() => {
    setKnownBadAsk((entry, message) => new Promise<boolean>((answer) => setKnownBad({ entry, message, answer })));
    return () => setKnownBadAsk(null);
  }, []);
  const [disks, setDisks] = useState<DiskSummary[] | null>(null);
  const [diskInfo, setDiskInfo] = useState<Record<string, DiskState>>({});
  const [tabs, setTabs] = useState<TabState[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [selection, setSelection] = useState<Record<string, Entry | null>>({});
  const [reloadKey, setReloadKey] = useState(0);
  const [addOpen, setAddOpen] = useState(false);
  const [exportRequest, setExportRequest] = useState<ExportRequest | null>(null);
  const [unlockRequest, setUnlockRequest] = useState<UnlockRequest | null>(null);
  const [analysisRequest, setAnalysisRequest] = useState<AnalysisRequest | null>(null);
  const [sidebar, setSidebar] = useState<"explorer" | "azure" | "aws" | "gcp">("explorer");
  const [explorerWidth, setExplorerWidth] = useState(420);
  const [propsOpen, setPropsOpen] = useState(true);
  const [propsWidth, setPropsWidth] = useState(320);
  const [activitiesOpen, setActivitiesOpen] = useState(true);
  const [activitiesHeight, setActivitiesHeight] = useState(150);
  const nextId = useRef(1);

  // -- the narrow window: one pane at a time ---------------------------------------------------
  const [pane, setPane] = useState<Pane>("explorer");
  const [paneAsked, setPaneAsked] = useState(0);
  // before the panes are hidden: the one with the focus is the one to keep
  const narrow = useMedia(NARROW, (now) => {
    const at = paneOf(document.activeElement);
    if (now && at) setPane(at);
    setPaneAsked((n) => n + 1);
  });
  const show = useCallback((next: Pane) => {
    setPane(next);
    setPaneAsked((n) => n + 1);
  }, []);
  // The focus follows the pane shown. A menu or dialog closing can give it, a moment later, to what is now hidden
  // (it ends on the page's body), and a folder's list arrives after its pane: for a few seconds, or until the focus is
  // moved elsewhere, a focus found on the body is put back, and one on the waiting pane goes to its list.
  useEffect(() => {
    if (!paneAsked) return;
    if (!narrow) {
      // widened: the pane buttons and their focus are gone
      if (document.activeElement === document.body) focusPane(pane);
      return;
    }
    let waiting = focusPane(pane);
    const until = performance.now() + 5000;
    let frame = 0;
    const watch = () => {
      const now = document.activeElement;
      if (!now || now === document.body) waiting = focusPane(pane);
      else if (waiting && now === waiting && document.querySelector(PANE_FIRST[pane])) {
        document.querySelector<HTMLElement>(PANE_FIRST[pane])?.focus();
        waiting = undefined;
      }
      if (performance.now() < until) frame = requestAnimationFrame(watch);
    };
    frame = requestAnimationFrame(watch);
    return () => cancelAnimationFrame(frame);
  }, [paneAsked]); // eslint-disable-line react-hooks/exhaustive-deps

  const loadDisks = useCallback(async () => {
    try {
      setDisks(await api.disks());
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "error");
      setDisks([]);
    }
  }, [notify]);

  const inAzure = (name: string) => disks?.find((d) => d.name === name)?.placement?.cloud === "azure";

  const loadDisk = useCallback(async (name: string, force = false) => {
    setDiskInfo((d) => (force || !(name in d) ? { ...d, [name]: "loading" } : d));
    try {
      // A forced load also makes the server re-read the source URL and volume list (e.g. a CLI unlock).
      const value = await api.disk(name, force);
      setDiskInfo((d) => ({ ...d, [name]: value }));
    } catch (e) {
      setDiskInfo((d) => ({
        ...d,
        [name]: { error: e instanceof Error ? e.message : String(e), code: e instanceof ApiError ? e.code : undefined },
      }));
    }
  }, []);

  useEffect(() => {
    loadDisks();
    api.info().then(setInfo, () => undefined);
  }, [loadDisks]);

  const askCase = useCallback(() => {
    api.caseStatus().then(setCaseStatus, () => setCaseStatus(null));
  }, []);

  useEffect(() => {
    const ask = askCase;
    ask();
    const timer = window.setInterval(ask, 30_000);
    window.addEventListener("focus", ask);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", ask);
    };
  }, []);

  const openResults = useCallback((job: Job) => {
    setTabs((ts) => {
      const existing = ts.find((t) => t.kind === "results" && t.jobId === job.id);
      if (existing) {
        setActiveId(existing.id);
        return ts;
      }
      const where = job.disk ? `${job.disk}${job.volume ? ` / ${job.volume}` : ""}` : "";
      const tab: ResultsTabState = {
        id: `t${nextId.current++}`,
        kind: "results",
        jobId: job.id,
        disk: job.disk ?? "",
        title: `${job.analysis ? ANALYSIS_TITLES[job.analysis] : job.title}${where ? `: ${where}` : ""}`,
      };
      setActiveId(tab.id);
      return [...ts, tab];
    });
  }, []);

  const onJobFinished = useCallback(
    (job: Job) => {
      if (job.kind === "index") {
        if (job.disk) loadDisk(job.disk, false);
        setReloadKey((k) => k + 1);
      }
      if (job.kind === "analysis" && job.status === "done") openResults(job);
      if (job.kind === "azure" || job.kind === "aws" || job.kind === "gcp") loadDisks();
      notify(
        job.status === "done" ? `${job.title}: done` : `${job.title}: ${job.status}. ${job.message}`,
        job.status === "done" ? "success" : job.status === "error" ? "error" : "info",
      );
    },
    [loadDisk, loadDisks, notify, openResults],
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
    show("editor");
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

  // A file opened as a disk of its own (the owner's request of 2026-12-18): listed with the other disks (the tree names
  // it by the file and where it was), and its volume opened when it has one, else its overview.
  const openInside = async (disk: string, volume: string, entry: Entry) => {
    try {
      const opened = await api.openInner(disk, volume, entry.path);
      await loadDisks();
      loadDisk(opened.name);
      const volumes = opened.volumes ?? [];
      if (volumes.length === 1) openFolder(opened.name, volumes[0].label, "/");
      else openDisk(opened.name);
      notify(`Opened ${entry.name} as a disk`, "success");
    } catch (e) {
      notify(`Could not open ${entry.name} inside: ${e instanceof Error ? e.message : e}`, "error");
    }
  };

  const openDisk = (disk: string, stay = false) => {
    if (!stay) show("editor");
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

  // The tab strip by keyboard, as the ARIA tabs pattern has it: one Tab stop, the arrows, Home and End move between
  // the tabs, and Delete closes one. The focus then goes to the tab shown, not back to the top of the page.
  const focusTab = useRef(false);
  useEffect(() => {
    if (!focusTab.current) return;
    focusTab.current = false;
    if (activeId) document.getElementById(tabDomId(activeId))?.focus();
  }, [activeId, tabs]);
  const onTabKey = (e: React.KeyboardEvent, index: number) => {
    if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;      // Alt+Left is Back
    const n = tabs.length;
    const to = ({ ArrowLeft: (index + n - 1) % n, ArrowRight: (index + 1) % n, Home: 0, End: n - 1 } as Record<string, number>)[e.key];
    if (to === undefined && e.key !== "Delete") return;
    e.preventDefault();
    if (e.key === "Delete") {
      focusTab.current = true;
      closeTab(tabs[index].id);
    } else if (to !== index) {
      focusTab.current = true;
      setActiveId(tabs[to].id);
    }
  };

  // Alt+Left / Alt+Right navigate the active tab.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!e.altKey || !activeId) return;
      // preventDefault: in browsers where Alt+Left is Back it would otherwise leave the app too (D-820)
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        goBack(activeId);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        goForward(activeId);
      }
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

  const requestAnalysis = (disk: string, volume: VolumeInfo | string | null, kind: AnalysisKind) => {
    let fsType: string | null = null;
    let label: string | null = null;
    if (volume !== null) {
      label = typeof volume === "string" ? volume : volume.label;
      const state = diskInfo[disk];
      const info =
        typeof volume === "string"
          ? state && state !== "loading" && !("error" in state)
            ? state.volumes.find((v) => v.label === volume)
            : undefined
          : volume;
      fsType = info?.fs_type ?? null;
    }
    setAnalysisRequest({ disk, volume: label, kind, fsType });
  };

  const removeDisk = async (name: string) => {
    if (!window.confirm(`Remove "${name}" from the list? The saved URL is deleted; cached data stays.`)) return;
    try {
      await api.removeDisk(name);
      // as closeTab: the active tab moves to one left, never stays on a removed one (D-820)
      setTabs((ts) => {
        const rest = ts.filter((t) => t.disk !== name);
        setActiveId((id) => (rest.some((t) => t.id === id) ? id : (rest[0]?.id ?? null)));
        return rest;
      });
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
    if (activeTab.kind === "results") return null;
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
      : activeTab.kind === "results"
        ? null
        : { disk: activeTab.disk, volume: activeTab.volume, path: activeTab.path }
    : null;

  // A disk opened inside another is shown by its file's name and where it was, not its saved name (a hash)
  const shown = (disk: string) => {
    const d = disks?.find((x) => x.name === disk);
    return (d && innerLabel(d.description)) ?? disk;
  };
  const tabTitle = (t: TabState) =>
    printable(t.kind === "disk" ? shown(t.disk) : t.kind === "results" ? t.title : t.path === "/" ? `${shown(t.disk)} : ${t.volume}` : baseName(t.path));

  const showProps = narrow ? pane === "props" : propsOpen;
  const running = jobs.filter((j) => j.status === "running").length;
  const paneNames: Record<Pane, string> = {
    explorer: { explorer: "Explorer", azure: "Azure", aws: "AWS", gcp: "Google Cloud" }[sidebar],
    editor: "Files",
    props: "Properties",
    activities: "Activities",
  };

  return (
    <div className={narrow ? "app narrow" : "app"} data-pane={narrow ? pane : undefined}>
      <header className="titlebar">
        <ProductIcon />
        <h1 className="title">Cloud Disk Explorer</h1>
        <span className="subtitle">read-only disk image browser{info ? ` · v${info.about?.version ?? info.version}` : ""}</span>
        <span className="spacer" />
        {caseStatus && (
          <CaseMenu status={caseStatus} refresh={askCase} notify={notify} onNotes={() => setNotesOpen(true)} />
        )}
        {caseStatus?.open && (
          <Button
            size="small"
            appearance="transparent"
            className="titlebar-button"
            icon={<Notepad16Regular />}
            onClick={() => setNotesOpen(true)}
          >
            Notes
          </Button>
        )}
        <Button
          size="small"
          appearance="transparent"
          className="titlebar-button"
          icon={<Settings16Regular />}
          onClick={() => setSettingsOpen(true)}
        >
          Settings
        </Button>
        <Button
          size="small"
          appearance="transparent"
          className="titlebar-button"
          icon={<Info16Regular />}
          onClick={() => setAboutOpen(true)}
        >
          About
        </Button>
      </header>
      {aboutOpen && <AboutDialog info={info} onClose={() => setAboutOpen(false)} />}
      {settingsOpen && <SettingsDialog onClose={() => setSettingsOpen(false)} notify={notify} />}
      <BookmarkDialog request={bookmark} onClose={() => setBookmark(null)} notify={notify} />
      <NotesDialog
        open={notesOpen}
        caseName={caseStatus?.open ? caseStatus.name : null}
        onClose={() => setNotesOpen(false)}
        notify={notify}
      />
      {knownBad && (
        <KnownBadDialog
          entry={knownBad.entry}
          message={knownBad.message}
          onAnswer={(yes) => {
            knownBad.answer(yes);
            setKnownBad(null);
          }}
        />
      )}
      {narrow && (
        <nav className="panebar" aria-label="Panes">
          {(Object.keys(paneNames) as Pane[]).map((p) => (
            <button
              key={p}
              type="button"
              aria-current={p === pane ? "true" : undefined}
              aria-label={p === "activities" && running ? `Activities (${running} running)` : undefined}
              onClick={() => show(p)}
            >
              {paneNames[p]}
              {p === "activities" && running > 0 && ` (${running})`}
            </button>
          ))}
        </nav>
      )}
      <div className="body">
        <div className="activitybar" role="toolbar" aria-orientation={narrow ? "horizontal" : "vertical"} aria-label="Views">
          <Tooltip content="Explorer" relationship="label" positioning="after">
            <Button
              appearance="subtle"
              className={sidebar === "explorer" ? "active" : undefined}
              icon={<FolderOpen24Regular />}
              aria-pressed={sidebar === "explorer"}
              onClick={() => setSidebar("explorer")}
            />
          </Tooltip>
          <Tooltip content="Azure" relationship="label" positioning="after">
            <Button
              appearance="subtle"
              className={sidebar === "azure" ? "active" : undefined}
              icon={<Cloud24Regular />}
              aria-pressed={sidebar === "azure"}
              onClick={() => setSidebar("azure")}
            />
          </Tooltip>
          <Tooltip content="AWS" relationship="label" positioning="after">
            <Button
              appearance="subtle"
              className={sidebar === "aws" ? "active" : undefined}
              icon={<CloudCube24Regular />}
              aria-pressed={sidebar === "aws"}
              onClick={() => setSidebar("aws")}
            />
          </Tooltip>
          <Tooltip content="Google Cloud" relationship="label" positioning="after">
            <Button
              appearance="subtle"
              className={sidebar === "gcp" ? "active" : undefined}
              icon={<CloudDesktop24Regular />}
              aria-pressed={sidebar === "gcp"}
              onClick={() => setSidebar("gcp")}
            />
          </Tooltip>
          <Tooltip content="Add disk" relationship="label" positioning="after">
            <Button appearance="subtle" icon={<Add24Regular />} onClick={() => setAddOpen(true)} />
          </Tooltip>
          {!narrow && (
            <Tooltip content={activitiesOpen ? "Hide activities" : "Show activities"} relationship="label" positioning="after">
              <Button
                appearance="subtle"
                icon={<DocumentBulletList24Regular />}
                onClick={() => setActivitiesOpen((o) => !o)}
                aria-pressed={activitiesOpen}
              />
            </Tooltip>
          )}
        </div>
        {sidebar === "gcp" ? (
          <PanelBoundary name="Google Cloud" width={explorerWidth}>
          <GcpPanel
            width={explorerWidth}
            jobs={jobs}
            onStarted={(job) => {
              setActivitiesOpen(true);
              track(job);
            }}
            notify={notify}
            onDisksChanged={loadDisks}
          />
          </PanelBoundary>
        ) : sidebar === "aws" ? (
          <PanelBoundary name="AWS" width={explorerWidth}>
          <AwsPanel
            width={explorerWidth}
            jobs={jobs}
            onStarted={(job) => {
              setActivitiesOpen(true);
              track(job);
            }}
            onChanged={loadDisks}
            notify={notify}
          />
          </PanelBoundary>
        ) : sidebar === "azure" ? (
          <PanelBoundary name="Azure" width={explorerWidth}>
          <AzurePanel
            width={explorerWidth}
            jobs={jobs}
            onStarted={(job) => {
              setActivitiesOpen(true);
              track(job);
            }}
            onChanged={loadDisks}
            notify={notify}
          />
          </PanelBoundary>
        ) : (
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
          onUnlock={(disk, volume) => setUnlockRequest({ disk, volume, azure: inAzure(disk) })}
          onAddDisk={() => setAddOpen(true)}
          onAzureJob={(job) => {
            setActivitiesOpen(true);
            track(job);
          }}
          onDisksChanged={loadDisks}
          notify={notify}
          onRemoveDisk={removeDisk}
          onAnalyze={(disk, volume, kind) => requestAnalysis(disk, volume, kind)}
        />
        )}
        {!narrow && (
          <Splitter direction="v" label="Explorer width" value={explorerWidth} min={180} max={800}
            onDrag={(d) => setExplorerWidth((w) => clamp(w + d, 180, 800))} />
        )}
        <div className="center">
          <div className="workspace">
            <main className="editor">
              {tabs.length > 0 && (
                <div className="tabstrip">
                  {/* The list owns the tabs alone: a tab list may not hold the Close buttons drawn between them */}
                  <div role="tablist" aria-label="Open folders" aria-owns={tabs.map((t) => tabDomId(t.id)).join(" ")} />
                  {tabs.map((t, index) => (
                    <div key={t.id} className={`tab${t.id === activeId ? " active" : ""}`}>
                      <button
                        className="tab-button"
                        role="tab"
                        id={tabDomId(t.id)}
                        aria-selected={t.id === activeId}
                        aria-controls={`${tabDomId(t.id)}-panel`}
                        aria-keyshortcuts="Delete"
                        tabIndex={t.id === activeId ? 0 : -1}
                        onKeyDown={(e) => onTabKey(e, index)}
                        title={printable(t.kind === "folder" ? `${shown(t.disk)} / ${t.volume}: ${t.path}` : t.kind === "results" ? t.title : shown(t.disk))}
                        onClick={() => setActiveId(t.id)}
                        onAuxClick={(e) => e.button === 1 && closeTab(t.id)}
                      >
                        {t.kind === "disk" ? <HardDrive16Regular /> : t.kind === "results" ? <Beaker16Regular /> : <Folder16Regular />}
                        <span className="tab-label">{tabTitle(t)}</span>
                      </button>
                      <Button
                        className="tab-close"
                        size="small"
                        appearance="subtle"
                        icon={<Dismiss16Regular />}
                        aria-label={`Close ${tabTitle(t)}`}
                        tabIndex={t.id === activeId ? 0 : -1}
                        onClick={() => {
                          focusTab.current = true;
                          closeTab(t.id);
                        }}
                      />
                    </div>
                  ))}
                </div>
              )}
              {tabs.map((t) => (
                <div
                  key={t.id}
                  role="tabpanel"
                  id={`${tabDomId(t.id)}-panel`}
                  aria-labelledby={tabDomId(t.id)}
                  hidden={t.id !== activeId}
                  style={{ display: t.id === activeId ? "flex" : "none", flexDirection: "column", flex: 1, minHeight: 0 }}
                >
                  {t.kind !== "results" && t.id === activeId && (
                    <SourceChanged
                      disk={t.disk}
                      asked={t.kind === "folder" ? `${t.volume}\n${t.path}\n${selection[t.id]?.path ?? ""}\n${reloadKey}` : t.id}
                    />
                  )}
                  {t.kind === "disk" ? (
                    <DiskOverview
                      name={t.disk}
                      state={diskInfo[t.disk]}
                      jobs={jobs}
                      onOpenVolume={(label) => openFolder(t.disk, label, "/")}
                      onBuildIndex={(label) => buildIndex(t.disk, label)}
                      onUnlock={(volume) => setUnlockRequest({ disk: t.disk, volume, azure: inAzure(t.disk) })}
                      onRetry={() => loadDisk(t.disk, true)}
                      onPageRanges={() => requestAnalysis(t.disk, null, "pageranges")}
                      onCheckDisk={() => requestAnalysis(t.disk, null, "check-disk")}
                      onCheckImage={() => requestAnalysis(t.disk, null, "check-image")}
                    />
                  ) : t.kind === "results" ? (
                    <ResultsView tab={t} job={jobs.find((j) => j.id === t.jobId)} notify={notify} />
                  ) : (
                    <FolderView
                      tab={t}
                      active={t.id === activeId}
                      reloadKey={reloadKey}
                      volumeInfo={(() => {
                        const s = diskInfo[t.disk];
                        return s && s !== "loading" && !("error" in s)
                          ? s.volumes.find((v) => v.label === t.volume)
                          : undefined;
                      })()}
                      jobs={jobs}
                      findLimit={info?.find_limit ?? 5000}
                      propertiesOpen={showProps}
                      onToggleProperties={() => (narrow ? show("props") : setPropsOpen((o) => !o))}
                      onNavigate={(path) => navigate(t.id, path)}
                      onBack={() => goBack(t.id)}
                      onForward={() => goForward(t.id)}
                      onSelect={(entry) => setSelection((s) => ({ ...s, [t.id]: entry }))}
                      onExport={(entries) => requestExport(t, entries)}
                      onBookmark={caseStatus?.open ? (entry) => setBookmark({ disk: t.disk, volume: t.volume, entry }) : undefined}
                      onBuildIndex={() => buildIndex(t.disk, t.volume)}
                      onAnalyze={(kind) => requestAnalysis(t.disk, t.volume, kind)}
                      onOpenInside={(entry) => openInside(t.disk, t.volume, entry)}
                      diskLabel={shown(t.disk)}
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
            {showProps && (
              <>
                {!narrow && (
                  <Splitter direction="v" label="Properties width" value={propsWidth} min={220} max={720}
                    onDrag={(d) => setPropsWidth((w) => clamp(w - d, 220, 720))} />
                )}
                <PropertiesPane target={target} width={propsWidth} notify={notify}
                                onClose={() => (narrow ? show("editor") : setPropsOpen(false))}
                                onZoneChanged={() => setReloadKey((n) => n + 1)}
                                onEncodingChanged={(name) => { void loadDisk(name, true); setReloadKey((n) => n + 1); }} />
              </>
            )}
          </div>
          {activitiesOpen && !narrow && (
            <Splitter direction="h" label="Activities height" value={activitiesHeight} min={80} max={600}
              onDrag={(d) => setActivitiesHeight((h) => clamp(h - d, 80, 600))} />
          )}
          <ActivitiesPane
            jobs={jobs}
            open={narrow || activitiesOpen}
            height={activitiesHeight}
            onToggle={() => setActivitiesOpen((o) => !o)}
            onChanged={refreshJobs}
            onOpenResults={(job) => {
              openResults(job);
              show("editor");   // asked for; one that opens by itself when its job ends leaves the pane as it is
            }}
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
      <AnalysisDialog
        request={analysisRequest}
        home={info?.home ?? "~"}
        disks={(disks ?? []).map((d) => d.name)}
        diskInfo={diskInfo}
        onLoadDisk={(name) => loadDisk(name)}
        onClose={() => setAnalysisRequest(null)}
        onStarted={(job) => {
          setAnalysisRequest(null);
          setActivitiesOpen(true);
          track(job);
          notify(`${job.title} started; see Activities`, "info");
        }}
      />
      <Toaster toasterId={toasterId} position="bottom-end" />
    </div>
  );
}
