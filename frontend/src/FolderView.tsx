import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Breadcrumb,
  BreadcrumbButton,
  BreadcrumbDivider,
  BreadcrumbItem,
  Button,
  Dropdown,
  Menu,
  MenuDivider,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  Option,
  ProgressBar,
  SearchBox,
  Spinner,
  Toolbar,
  ToolbarButton,
  ToolbarDivider,
  ToolbarToggleButton,
  Tooltip,
} from "@fluentui/react-components";
import {
  ArrowClockwise20Regular,
  ArrowDownload16Regular,
  ArrowDownload20Regular,
  ArrowExportLtr16Regular,
  ArrowExportLtr20Regular,
  ArrowLeft20Regular,
  ArrowRight20Regular,
  ArrowUp20Regular,
  Beaker20Regular,
  Bookmark16Regular,
  Copy16Regular,
  Copy20Regular,
  DatabaseSearchRegular,
  Delete20Regular,
  DocumentSearch16Regular,
  Dismiss16Regular,
  FolderOpen16Regular,
  HardDrive20Regular,
  Info16Regular,
  PanelRight20Regular,
  WarningRegular,
} from "@fluentui/react-icons";
import { api, ApiError, entryKey, FIND_FILTERS, startDownload, type AnalysisKind, type Entry, type FindFilter, type Job, type VolumeInfo } from "./api";
import { FileViewer } from "./FileViewer";

/** File names cdexp may open as a disk of their own: archives and disk images (the server says when it cannot). */
const CONTAINER = /\.(zip|7z|rar|r00|tar|tgz|tbz2?|txz|gz|bz2|xz|zst|cab|jar|apk|docx|xlsx|pptx|e01|ex01|s01|l01|lx01|ad1|aff4|vhd|vhdx|avhdx|vmdk|vdi|qcow2?|hdd|hds|dmg|sparseimage|sparsebundle|iso|img|ima|dd|raw|bin|mdf|udf|adf|d64)$/i;
import { AnalyzeMenuItems } from "./AnalysisDialogs";
import { ContextMenuAt, type MenuPoint } from "./ContextMenu";
import { FileGrid, sortEntries, type SortState } from "./FileGrid";
import { displayName, exactSize, formatBytes, formatCount, fsLabel, looked, parentPath, printable, streamNoun } from "./format";

export interface FolderTabState {
  id: string;
  kind: "folder";
  disk: string;
  volume: string;
  path: string;
  back: string[];
  forward: string[];
}

interface Props {
  tab: FolderTabState;
  active: boolean;
  /** Changes when an index job ends or a volume is unlocked (App's reloadKey): the listing is read again. */
  reloadKey?: number;
  volumeInfo: VolumeInfo | undefined;
  jobs: Job[];
  findLimit: number;
  propertiesOpen: boolean;
  onToggleProperties: () => void;
  onNavigate: (path: string) => void;
  onBack: () => void;
  onForward: () => void;
  onSelect: (entry: Entry | null) => void;
  onExport: (entries: Entry[]) => void;
  /** Set while a case is open (GET /api/case): bookmarks go in its record, and there is nowhere else. */
  onBookmark?: (entry: Entry) => void;
  onBuildIndex: () => void;
  onAnalyze: (kind: AnalysisKind) => void;
  /** Open a file as a disk of its own (an archive or image inside this volume): the owner's request, 2026-12-18. */
  onOpenInside?: (entry: Entry) => void;
  /** The disk's name as shown: an inner disk's file and where it was, else its saved name. */
  diskLabel?: string;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
}

interface SearchResults {
  pattern: string;
  /** The pattern and the find --with filter, as shown. */
  label: string;
  entries: Entry[];
  truncated: boolean;
  note: string | null;
}

export function FolderView(props: Props) {
  const { tab, volumeInfo, jobs, notify, onSelect } = props;
  const [entries, setEntries] = useState<Entry[] | null>(null);
  // The folder has more entries than the pages loaded so far (the server sends them a page at a time).
  const [more, setMore] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  // The folder's own entry: its alternate data streams never appear among its children (the root's especially).
  const [folder, setFolder] = useState<Entry | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(false);
  const [showDeleted, setShowDeleted] = useState(true);
  const [filter, setFilter] = useState("");
  const [search, setSearch] = useState<SearchResults | null>(null);
  const [searching, setSearching] = useState(false);
  const [findWith, setFindWith] = useState<FindFilter | "">("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [sort, setSort] = useState<SortState>({ column: "name", direction: "asc" });
  const loadSeq = useRef(0);

  const load = useCallback(async () => {
    const seq = ++loadSeq.current;
    setLoading(true);
    setFolder(null);
    try {
      const page = await api.ls(tab.disk, tab.volume, tab.path, true);
      if (seq !== loadSeq.current) return;
      setEntries(page.entries);
      setMore(page.more);
      setNote(page.note);
      setError(null);
      const own = await api.entry(tab.disk, tab.volume, tab.path).catch(() => null);
      if (seq === loadSeq.current) setFolder(own);
    } catch (e) {
      if (seq !== loadSeq.current) return;
      setEntries(null);
      setMore(false);
      setNote(null);
      setError(e instanceof ApiError ? e : new ApiError(String(e), 0, "error"));
    } finally {
      if (seq === loadSeq.current) setLoading(false);
    }
  }, [tab.disk, tab.volume, tab.path]);

  const loadMore = async () => {
    if (!entries) return;
    const seq = loadSeq.current;
    setLoadingMore(true);
    try {
      const page = await api.ls(tab.disk, tab.volume, tab.path, true, entries.length);
      if (seq !== loadSeq.current) return;
      setEntries([...entries, ...page.entries]);
      setMore(page.more);
    } catch (e) {
      notify(`Could not load more entries: ${e instanceof Error ? e.message : e}`, "error");
    } finally {
      if (seq === loadSeq.current) setLoadingMore(false);
    }
  };

  useEffect(() => {
    setSelected(new Set());
    setSearch(null);
    setFilter("");
    onSelect(null);
    load();
  }, [load]); // eslint-disable-line react-hooks/exhaustive-deps

  // An index build for this volume: show its progress, then load when it finishes.
  const indexJob = useMemo(
    () =>
      [...jobs]
        .filter((j) => j.kind === "index" && j.disk === tab.disk && j.volume === tab.volume)
        .sort((a, b) => b.started - a.started)[0],
    [jobs, tab.disk, tab.volume],
  );
  const notIndexed = error?.code === "not_indexed";
  // read again when an index job ends or a volume is unlocked (App's reloadKey), whatever the listing showed: a
  // rebuild, or an unlock after a 423 "locked", left it stale until the user moved (the engineering review's D-821).
  // Not on the first render, which loads already
  const seenReload = useRef(props.reloadKey);
  useEffect(() => {
    if (props.reloadKey === seenReload.current) return;
    seenReload.current = props.reloadKey;
    load();
  }, [props.reloadKey, load]);

  const source = search ? search.entries : entries ?? [];
  const rows = useMemo(() => {
    const needle = looked(search ? "" : filter.trim());
    const visible = source.filter(
      (e) => (showDeleted || !e.deleted) && (!needle || looked(e.name).includes(needle)),
    );
    return sortEntries(visible, sort);
  }, [source, showDeleted, filter, search, sort]);

  const selectedEntries = useMemo(() => rows.filter((e) => selected.has(entryKey(e))), [rows, selected]);
  const single = selectedEntries.length === 1 ? selectedEntries[0] : null;

  const open = (entry: Entry) => {
    if (entry.kind === "dir" && !entry.stream) props.onNavigate(entry.path);
    else download(entry);
  };

  const download = async (entry: Entry) => {
    try {
      if (await startDownload(tab.disk, tab.volume, entry, entry.stream ?? ""))
        notify(`Downloading ${displayName(entry.name)}${entry.stream ? `:${printable(entry.stream)}` : ""}`, "info");
    } catch (e) {
      notify(`Download failed: ${e instanceof Error ? e.message : e}`, "error");
    }
  };

  // The right-click menu: the entries it applies to, and where it opened.
  const [menu, setMenu] = useState<{ entries: Entry[]; at: MenuPoint } | null>(null);
  // The file viewer's entry (the owner's request of 2026-12-18)
  const [viewing, setViewing] = useState<Entry | null>(null);

  const downloadVariant = async (entry: Entry, variant: "slack" | "record-slack", what: string) => {
    try {
      if (await startDownload(tab.disk, tab.volume, entry, "", variant)) notify(`Downloading the ${what} of ${displayName(entry.name)}`, "info");
    } catch (e) {
      notify(`Download failed: ${e instanceof Error ? e.message : e}`, "error");
    }
  };

  const copyPath = async (chosen: Entry[] = selectedEntries) => {
    const paths = chosen.length ? chosen.map((e) => e.path) : [tab.path];
    // The escaped form, as shown and as cdexp accepts it typed back: it holds no line break or control
    // character, so one path per line stays unambiguous and nothing pasted can run as a command.
    const text = paths.map(printable).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      notify(chosen.length > 1 ? `Copied ${chosen.length} paths` : `Copied ${text}`, "success");
    } catch {
      notify("Could not access the clipboard", "error");
    }
  };

  const ItemActions = () => {
    const chosen = menu?.entries ?? [];
    const one = chosen.length === 1 ? chosen[0] : null;
    const ntfs = volumeInfo?.fs_type === "ntfs";
    const plain = one && !one.stream && one.ref !== null && one.ref !== undefined;   // an NTFS file or folder itself
    return (
      <>
        {one && one.kind === "dir" && !one.stream && (
          <MenuItem icon={<FolderOpen16Regular />} onClick={() => props.onNavigate(one.path)}>
            Open
          </MenuItem>
        )}
        {one && (one.kind === "file" || one.stream) && (
          <MenuItem icon={<DocumentSearch16Regular />} onClick={() => setViewing(one)}>
            View
          </MenuItem>
        )}
        {one && one.kind === "file" && !one.stream && props.onOpenInside && CONTAINER.test(one.name) && (
          <MenuItem icon={<FolderOpen16Regular />} onClick={() => props.onOpenInside?.(one)}>
            Open inside
          </MenuItem>
        )}
        {one && (one.kind !== "dir" || one.stream) && (
          <MenuItem icon={<ArrowDownload16Regular />} onClick={() => download(one)}>
            Download
          </MenuItem>
        )}
        {ntfs && plain && one.kind === "file" && (
          <MenuItem icon={<ArrowDownload16Regular />} onClick={() => downloadVariant(one, "slack", "file slack")}>
            Download file slack
          </MenuItem>
        )}
        {ntfs && plain && (one.kind === "file" || one.kind === "dir") && (
          <MenuItem icon={<ArrowDownload16Regular />} onClick={() => downloadVariant(one, "record-slack", "MFT record slack")}>
            Download MFT record slack
          </MenuItem>
        )}
        {one && <MenuDivider />}
        <MenuItem icon={<ArrowExportLtr16Regular />} onClick={() => props.onExport(chosen)}>
          {chosen.length > 1 ? `Export ${chosen.length} items…` : "Export…"}
        </MenuItem>
        <MenuItem icon={<Copy16Regular />} onClick={() => copyPath(chosen)}>
          {chosen.length > 1 ? "Copy paths" : "Copy path"}
        </MenuItem>
        {one && !one.stream && (
          <MenuItem
            icon={<Bookmark16Regular />}
            disabled={!props.onBookmark}
            title={props.onBookmark ? undefined : "Open a case first: the title bar's No case open button"}
            // after the menu has closed: a dialog mounted while it is open is left aria-hidden by its modalizer
            onClick={() => window.setTimeout(() => props.onBookmark?.(one), 0)}
          >
            Bookmark…
          </MenuItem>
        )}
        {search && one && (
          <MenuItem
            icon={<FolderOpen16Regular />}
            onClick={() => {
              setSearch(null);
              props.onNavigate(parentPath(one.path));
            }}
          >
            Show in folder
          </MenuItem>
        )}
        {one && (
          <>
            <MenuDivider />
            <MenuItem icon={<Info16Regular />} onClick={() => !props.propertiesOpen && props.onToggleProperties()}>
              Properties
            </MenuItem>
          </>
        )}
      </>
    );
  };

  const runSearch = async (raw: string, filter: FindFilter | "" = findWith) => {
    const text = raw.trim();
    if (!text && !filter) {
      setSearch(null);
      return;
    }
    // With a --with filter, an empty pattern searches every name, as `cdexp find '*' --with ...`.
    const pattern = !text ? "*" : /[*?]/.test(text) ? text : `*${text}*`;
    setSearching(true);
    try {
      const result = await api.find(tab.disk, tab.volume, pattern, true, filter ? [filter] : []);
      setSearch({ pattern, label: filter ? `${pattern} with ${filter}` : pattern, ...result });
      setSelected(new Set());
      onSelect(null);
    } catch (e) {
      notify(`Search failed: ${e instanceof Error ? e.message : e}`, "error");
    } finally {
      setSearching(false);
    }
  };

  const segments = tab.path.split("/").filter(Boolean);
  // Deleted entries that match the name filter (shown, or hidden by the deleted toggle).
  const needle = looked(search ? "" : filter.trim());
  const deletedCount = source.filter((e) => e.deleted && (!needle || looked(e.name).includes(needle))).length;
  const atRoot = tab.path === "/";
  const volumeTitle = volumeInfo
    ? `Volume ${volumeInfo.label} (${fsLabel(volumeInfo.fs_type)}, ${formatBytes(volumeInfo.size)})`
    : `Volume ${tab.volume}`;

  return (
    <>
      <div className="commandbar">
        <Toolbar
          aria-label="Folder commands"
          size="small"
          checkedValues={{ view: [...(showDeleted ? ["deleted"] : []), ...(props.propertiesOpen ? ["props"] : [])] }}
          onCheckedValueChange={(_, data) => {
            setShowDeleted(data.checkedItems.includes("deleted"));
            if (data.checkedItems.includes("props") !== props.propertiesOpen) props.onToggleProperties();
          }}
        >
          <Tooltip content="Back (Alt+Left)" relationship="label">
            <ToolbarButton icon={<ArrowLeft20Regular />} disabled={!tab.back.length} onClick={props.onBack} />
          </Tooltip>
          <Tooltip content="Forward (Alt+Right)" relationship="label">
            <ToolbarButton icon={<ArrowRight20Regular />} disabled={!tab.forward.length} onClick={props.onForward} />
          </Tooltip>
          <Tooltip content="Up one level (Backspace)" relationship="label">
            <ToolbarButton
              icon={<ArrowUp20Regular />}
              disabled={atRoot && !search}
              onClick={() => (search ? setSearch(null) : props.onNavigate(parentPath(tab.path)))}
            />
          </Tooltip>
          <ToolbarButton aria-label="Refresh" title="Refresh" icon={<ArrowClockwise20Regular />} onClick={() => (search ? runSearch(search.pattern) : load())}>
            <span className="cmd-label">Refresh</span>
          </ToolbarButton>
          <ToolbarDivider />
          <ToolbarButton
            aria-label="Download"
            title="Download the selected file"
            icon={<ArrowDownload20Regular />}
            disabled={!single || single.kind === "dir"}
            onClick={() => single && download(single)}
          >
            <span className="cmd-label">Download</span>
          </ToolbarButton>
          <Tooltip
            content={selectedEntries.length ? "Export the selected items with hashes and a manifest" : "Export this folder"}
            relationship="description"
          >
            <ToolbarButton
              aria-label="Export"
              icon={<ArrowExportLtr20Regular />}
              disabled={!!error || (!selectedEntries.length && !!search)}
              onClick={() => props.onExport(selectedEntries)}
            >
              <span className="cmd-label">Export</span>
            </ToolbarButton>
          </Tooltip>
          <ToolbarButton aria-label="Copy path" title="Copy path" icon={<Copy20Regular />} onClick={() => copyPath()}>
            <span className="cmd-label">Copy path</span>
          </ToolbarButton>
          <Menu positioning={{ autoSize: "height" }}>
            <MenuTrigger disableButtonEnhancement>
              <ToolbarButton aria-label="Analyze" title="Analyze this volume" icon={<Beaker20Regular />} disabled={notIndexed}>
                <span className="cmd-label">Analyze</span>
              </ToolbarButton>
            </MenuTrigger>
            <MenuPopover style={{ overflowY: "auto" }}>
              <MenuList>
                <AnalyzeMenuItems fsType={volumeInfo?.fs_type} onPick={props.onAnalyze} />
              </MenuList>
            </MenuPopover>
          </Menu>
          <ToolbarDivider />
          <ToolbarToggleButton name="view" value="deleted" aria-label="Show deleted" title="Show deleted entries" icon={<Delete20Regular />}>
            <span className="cmd-label">Show deleted</span>
          </ToolbarToggleButton>
          <ToolbarToggleButton name="view" value="props" aria-label="Properties" title="Show the Properties pane" icon={<PanelRight20Regular />}>
            <span className="cmd-label">Properties</span>
          </ToolbarToggleButton>
        </Toolbar>
        <Dropdown
          size="small"
          style={{ minWidth: 150 }}
          aria-label="Search filter (find --with)"
          title="Search filter (find --with)"
          placeholder="No filter"
          selectedOptions={[findWith]}
          value={findWith ? `with ${findWith}` : "No filter"}
          onOptionSelect={(_, d) => {
            const value = (d.optionValue ?? "") as FindFilter | "";
            setFindWith(value);
            if (value || search) runSearch(filter, value);
          }}
        >
          <Option value="" text="No filter">
            No filter
          </Option>
          {FIND_FILTERS.map((f) => (
            <Option key={f} value={f} text={`with ${f}`}>
              {f}
            </Option>
          ))}
        </Dropdown>
        <SearchBox
          size="small"
          style={{ width: 260 }}
          placeholder="Filter; Enter searches the volume"
          aria-label="Filter this folder by name, or press Enter to search the whole volume (wildcards * and ?)"
          value={filter}
          onChange={(_, data) => {
            setFilter(data.value);
            if (!data.value) setSearch(null);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") runSearch(filter);
          }}
          contentAfter={searching ? <Spinner size="extra-tiny" /> : undefined}
        />
      </div>
      <div className="addressbar">
        <Breadcrumb size="small" aria-label="Location">
          <BreadcrumbItem>
            <BreadcrumbButton icon={<HardDrive20Regular />} onClick={() => props.onNavigate("/")} current={atRoot}>
              {props.diskLabel ?? tab.disk} / {volumeTitle}
            </BreadcrumbButton>
          </BreadcrumbItem>
          {segments.map((segment, i) => {
            const path = "/" + segments.slice(0, i + 1).join("/");
            return [
              <BreadcrumbDivider key={`d${path}`} />,
              <BreadcrumbItem key={path}>
                <BreadcrumbButton current={i === segments.length - 1} onClick={() => props.onNavigate(path)}>
                  {displayName(segment)}
                </BreadcrumbButton>
              </BreadcrumbItem>,
            ];
          })}
        </Breadcrumb>
        {loading && <Spinner size="extra-tiny" />}
      </div>
      {!search && folder && Object.keys(folder.streams ?? {}).length > 0 && (
        <div className="search-banner">
          <MessageBar intent="warning">
            <MessageBarBody>
              This folder itself has {Object.keys(folder.streams).length} {streamNoun(volumeInfo?.fs_type, Object.keys(folder.streams).length !== 1)}, which{" "}
              {Object.keys(folder.streams).length === 1 ? "is" : "are"} not listed below:{" "}
              {Object.entries(folder.streams).map(([name, size], i) => (
                <span key={name}>
                  {i > 0 && ", "}
                  <Button
                    size="small"
                    appearance="transparent"
                    className="mono"
                    onClick={() =>
                      startDownload(tab.disk, tab.volume, folder, name).catch((e) =>
                        notify(`Download failed: ${e instanceof Error ? e.message : e}`, "error"),
                      )
                    }
                  >
                    :{printable(name)} ({formatBytes(size)})
                  </Button>
                </span>
              ))}
              . Exports of this folder include them.
            </MessageBarBody>
          </MessageBar>
        </div>
      )}
      {!search && note && (
        <div className="search-banner">
          <MessageBar intent={/(could not be|was) read (in part )?when the index was built/.test(note) ? "warning" : "info"}>
            <MessageBarBody>{printable(note.charAt(0).toUpperCase() + note.slice(1))}</MessageBarBody>
          </MessageBar>
        </div>
      )}
      {!search && more && entries && (
        <div className="search-banner">
          <MessageBar intent="warning">
            <MessageBarBody>
              This folder has more than {formatCount(entries.length)} entries; only those are shown, and sorting and
              the name filter apply to them only. Search the whole volume to find a name in the rest.
            </MessageBarBody>
            <MessageBarActions>
              <Button size="small" disabled={loadingMore} onClick={loadMore}>
                {loadingMore ? "Loading…" : "Load more"}
              </Button>
            </MessageBarActions>
          </MessageBar>
        </div>
      )}
      {search && (
        <div className="search-banner">
          <MessageBar intent={search.truncated ? "warning" : "info"}>
            <MessageBarBody>
              Search results for <b className="mono">{printable(search.label)}</b> in the whole volume:{" "}
              {formatCount(search.entries.length)} item(s)
              {search.truncated &&
                (search.entries.length >= props.findLimit
                  ? ` (showing the first ${formatCount(props.findLimit)}; refine the pattern)`
                  : " (not the whole list; refine the pattern)")}
              {search.note && <div>{printable(search.note.charAt(0).toUpperCase() + search.note.slice(1))}</div>}
            </MessageBarBody>
            <MessageBarActions>
              <Button
                size="small"
                icon={<Dismiss16Regular />}
                onClick={() => {
                  setSearch(null);
                  setFilter("");
                  setFindWith("");
                }}
              >
                Clear search
              </Button>
            </MessageBarActions>
          </MessageBar>
        </div>
      )}
      <div className="view-body">
        {notIndexed ? (
          <BuildIndex job={indexJob} volumeInfo={volumeInfo} onBuild={props.onBuildIndex} />
        ) : error ? (
          <div className="empty-state">
            <WarningRegular className="big-icon" />
            <div className="card">
              <b>Can&apos;t show {printable(tab.path)}</b>
              <span>{error.message}</span>
              <Button onClick={load}>Try again</Button>
            </div>
          </div>
        ) : entries === null ? (
          <div className="empty-state">
            <Spinner label="Loading…" />
          </div>
        ) : (
          <FileGrid
            fsType={volumeInfo?.fs_type}
            rows={rows}
            sort={sort}
            onSort={setSort}
            selected={selected}
            showPath={!!search}
            label={search ? "Search results" : `Contents of ${printable(tab.path)}`}
            emptyText={
              search
                ? "No matches."
                : filter
                  ? "No items match the filter. Press Enter to search the whole volume."
                  : "This folder is empty."
            }
            onSelect={(keys, focused) => {
              setSelected(keys);
              onSelect(keys.size ? focused : null);
            }}
            onOpen={open}
            onUp={atRoot ? undefined : () => props.onNavigate(parentPath(tab.path))}
            onContextMenu={(chosen, at) => setMenu({ entries: chosen, at })}
          />
        )}
        <ContextMenuAt at={menu?.at ?? null} onClose={() => setMenu(null)} label="Item actions">
          {menu && <ItemActions />}
        </ContextMenuAt>
        {viewing && (
          <FileViewer disk={tab.disk} volume={tab.volume} entry={viewing} onClose={() => setViewing(null)}
            notify={(text, kind) => notify(text, kind)}
            onOpenInside={props.onOpenInside ? () => { const file = viewing; setViewing(null); props.onOpenInside?.(file); }
              : undefined} />
        )}
      </div>
      <div className="statusbar" role="status">
        {!error && entries !== null && (
          <>
            <span>
              {formatCount(rows.length)} item(s)
              {!showDeleted && deletedCount > 0 && ` (${formatCount(deletedCount)} deleted hidden)`}
              {showDeleted && deletedCount > 0 && `, ${formatCount(deletedCount)} deleted`}
            </span>
            {selectedEntries.length > 0 && (
              <span>
                {formatCount(selectedEntries.length)} selected
                {selectedEntries.every((e) => e.kind !== "dir") &&
                  `, ${formatBytes(Number(selectedEntries.reduce((s, e) => s + (exactSize(e.size) ?? 0n), 0n)))}`}
              </span>
            )}
          </>
        )}
      </div>
    </>
  );
}

function BuildIndex({ job, volumeInfo, onBuild }: { job?: Job; volumeInfo?: VolumeInfo; onBuild: () => void }) {
  const running = job?.status === "running";
  const failed = job?.status === "error";
  const noFs = volumeInfo && !volumeInfo.fs_type;
  return (
    <div className="empty-state">
      <DatabaseSearchRegular className="big-icon" />
      <div className="card">
        <b style={{ fontSize: "var(--fontSizeBase400)" }}>
          {running ? "Building the index…" : "This volume hasn't been indexed yet"}
        </b>
        {noFs ? (
          <span>No supported filesystem was recognized on this volume, so it can&apos;t be browsed.</span>
        ) : running ? (
          <>
            <ProgressBar className="progress" value={job?.progress ?? undefined} thickness="large" />
            <span className="mono" style={{ fontSize: "var(--fontSizeBase100)" }}>
              {job?.message || "Starting…"}
            </span>
          </>
        ) : (
          <>
            <span>
              Cloud Disk Explorer reads the filesystem metadata once ({volumeInfo?.fs_type === "ntfs" ? "the $MFT" : "directories and inodes"}) and
              keeps a local index, so browsing and searching are instant afterwards. This is a one-time step, and it
              downloads only metadata.
            </span>
            {failed && (
              <MessageBar intent="error">
                <MessageBarBody>{job?.message}</MessageBarBody>
              </MessageBar>
            )}
            <Button appearance="primary" icon={<DatabaseSearchRegular />} onClick={onBuild}>
              {failed ? "Try again" : "Build index"}
            </Button>
          </>
        )}
      </div>
    </div>
  );
}
