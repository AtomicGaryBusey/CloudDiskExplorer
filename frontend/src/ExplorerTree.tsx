import { useCallback, useEffect, useState } from "react";
import type React from "react";
import {
  Button,
  Menu,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
  MenuDivider,
  Spinner,
  Tooltip,
  Tree,
  TreeItem,
  TreeItemLayout,
  type TreeOpenChangeData,
} from "@fluentui/react-components";
import {
  Add20Regular,
  ArrowClockwise16Regular,
  ArrowClockwise20Regular,
  Beaker16Regular,
  DataUsage16Regular,
  Database20Regular,
  DatabaseSearch20Regular,
  Delete16Regular,
  Folder20Filled,
  FolderOpen20Filled,
  HardDrive20Regular,
  Info16Regular,
  LockClosed20Regular,
  LockOpen16Regular,
  MoreHorizontal20Regular,
  Open16Regular,
  ServerMultiple20Regular,
  Warning16Regular,
} from "@fluentui/react-icons";
import { api, isLocked, type AnalysisKind, type DiskInfo, type DiskSummary, type Entry, type VolumeInfo } from "./api";
import { AnalyzeMenuItems } from "./AnalysisDialogs";
import { displayName, formatBytes, fsLabel } from "./format";

export type DiskState = DiskInfo | { error: string } | "loading";

interface Props {
  disks: DiskSummary[] | null;
  diskInfo: Record<string, DiskState>;
  activeLocation: { disk: string; volume?: string; path?: string } | null;
  reloadKey: number;
  onLoadDisk: (name: string, force?: boolean) => void;
  onReloadDisks: () => void;
  onOpenDisk: (name: string) => void;
  onOpenFolder: (disk: string, volume: string, path: string, newTab?: boolean) => void;
  onBuildIndex: (disk: string, volume: string) => void;
  onUnlock: (disk: string, volume: VolumeInfo) => void;
  onAddDisk: () => void;
  onRemoveDisk: (name: string) => void;
  /** Start an analysis: volume null for disk-level ones (page ranges). */
  onAnalyze: (disk: string, volume: VolumeInfo | null, kind: AnalysisKind) => void;
  width: number;
}

type FolderState = Entry[] | "loading" | { error: string };

const SEP = "\u0000";
const diskId = (d: string) => `d${SEP}${d}`;
const volId = (d: string, v: string) => `v${SEP}${d}${SEP}${v}`;
const folderId = (d: string, v: string, p: string) => `f${SEP}${d}${SEP}${v}${SEP}${p}`;

function ItemMenu({ children }: { children: React.ReactNode }) {
  return (
    <Menu positioning="below-end">
      <MenuTrigger disableButtonEnhancement>
        <Button
          size="small"
          appearance="subtle"
          icon={<MoreHorizontal20Regular />}
          aria-label="More actions"
          onClick={(e) => e.stopPropagation()}
        />
      </MenuTrigger>
      <MenuPopover>
        <MenuList>{children}</MenuList>
      </MenuPopover>
    </Menu>
  );
}

export function ExplorerTree(props: Props) {
  const { disks, diskInfo, activeLocation } = props;
  const [openItems, setOpenItems] = useState<Set<string>>(new Set(["root"]));
  const [folders, setFolders] = useState<Record<string, FolderState>>({});

  // Index builds or refreshes invalidate the folder cache; reload whatever is open.
  useEffect(() => {
    setFolders({});
  }, [props.reloadKey]);

  const loadFolder = useCallback(async (disk: string, volume: string, path: string) => {
    const id = folderId(disk, volume, path);
    setFolders((f) => ({ ...f, [id]: "loading" }));
    try {
      const rows = await api.ls(disk, volume, path, false);
      setFolders((f) => ({ ...f, [id]: rows.filter((r) => r.kind === "dir") }));
    } catch (e) {
      setFolders((f) => ({ ...f, [id]: { error: e instanceof Error ? e.message : String(e) } }));
    }
  }, []);

  const onOpenChange = (_: unknown, data: TreeOpenChangeData) => {
    const id = String(data.value);
    setOpenItems(new Set([...data.openItems].map(String)));
    if (!data.open) return;
    const [kind, disk, volume, path] = id.split(SEP);
    if (kind === "d" && !(disk in diskInfo)) props.onLoadDisk(disk);
    if (kind === "f" && !(id in folders)) loadFolder(disk, volume, path);
    if (kind === "v" && !(folderId(disk, volume, "/") in folders)) loadFolder(disk, volume, "/");
  };

  const isActive = (disk: string, volume?: string, path?: string) =>
    !!activeLocation &&
    activeLocation.disk === disk &&
    activeLocation.volume === volume &&
    (path === undefined ? activeLocation.path === undefined : activeLocation.path === path);

  const renderFolders = (disk: string, volume: string, path: string): React.ReactNode => {
    const state = folders[folderId(disk, volume, path)];
    if (state === undefined || state === "loading") {
      if (state === undefined) queueMicrotask(() => loadFolder(disk, volume, path));
      return (
        <TreeItem itemType="leaf" value={`${folderId(disk, volume, path)}${SEP}loading`}>
          <TreeItemLayout iconBefore={<Spinner size="extra-tiny" />}>
            <span className="tree-hint">Loading…</span>
          </TreeItemLayout>
        </TreeItem>
      );
    }
    if ("error" in state) {
      return (
        <TreeItem itemType="leaf" value={`${folderId(disk, volume, path)}${SEP}error`}>
          <TreeItemLayout iconBefore={<Warning16Regular />}>
            <span className="tree-hint">{state.error}</span>
          </TreeItemLayout>
        </TreeItem>
      );
    }
    if (!state.length) return null;
    return state.map((entry) => {
      const id = folderId(disk, volume, entry.path);
      const open = openItems.has(id);
      return (
        <TreeItem
          key={`${entry.path}${SEP}${entry.ref}`}
          itemType="branch"
          value={id}
          className={isActive(disk, volume, entry.path) ? "tree-active" : undefined}
        >
          <TreeItemLayout
            iconBefore={open ? <FolderOpen20Filled className="icon-folder" /> : <Folder20Filled className="icon-folder" />}
            onClick={() => props.onOpenFolder(disk, volume, entry.path)}
            onAuxClick={(e) => e.button === 1 && props.onOpenFolder(disk, volume, entry.path, true)}
            actions={
              <ItemMenu>
                <MenuItem icon={<Open16Regular />} onClick={() => props.onOpenFolder(disk, volume, entry.path, true)}>
                  Open in new tab
                </MenuItem>
              </ItemMenu>
            }
          >
            {displayName(entry.name)}
          </TreeItemLayout>
          {open && <Tree>{renderFolders(disk, volume, entry.path)}</Tree>}
        </TreeItem>
      );
    });
  };

  const renderVolume = (disk: string, v: VolumeInfo) => {
    const id = volId(disk, v.label);
    const open = openItems.has(id);
    const locked = isLocked(v);
    const openable = !!v.fs_type && !locked;
    const browsable = v.indexed && openable;
    return (
      <TreeItem
        key={v.label}
        itemType={browsable ? "branch" : "leaf"}
        value={id}
        className={isActive(disk, v.label, "/") ? "tree-active" : undefined}
      >
        <TreeItemLayout
          iconBefore={
            locked ? <LockClosed20Regular aria-label="Locked" className="icon-locked" /> : <Database20Regular />
          }
          onClick={() =>
            locked ? props.onUnlock(disk, v) : openable && props.onOpenFolder(disk, v.label, "/")
          }
          actions={
            <ItemMenu>
              {locked && (
                <MenuItem icon={<LockOpen16Regular />} onClick={() => props.onUnlock(disk, v)}>
                  Unlock…
                </MenuItem>
              )}
              {!locked && (
                <MenuItem
                  icon={<Open16Regular />}
                  disabled={!openable}
                  onClick={() => props.onOpenFolder(disk, v.label, "/", true)}
                >
                  Open in new tab
                </MenuItem>
              )}
              {!locked && (
                <MenuItem
                  icon={<DatabaseSearch20Regular />}
                  disabled={!openable}
                  onClick={() => props.onBuildIndex(disk, v.label)}
                >
                  {v.indexed ? "Rebuild index" : "Build index"}
                </MenuItem>
              )}
              {!locked && (
                <Menu>
                  <MenuTrigger disableButtonEnhancement>
                    <MenuItem icon={<Beaker16Regular />} disabled={!v.indexed || !openable}>
                      Analyze
                    </MenuItem>
                  </MenuTrigger>
                  <MenuPopover>
                    <MenuList>
                      <AnalyzeMenuItems fsType={v.fs_type} onPick={(kind) => props.onAnalyze(disk, v, kind)} />
                    </MenuList>
                  </MenuPopover>
                </Menu>
              )}
            </ItemMenu>
          }
        >
          <Tooltip content={`${v.description}${v.offset !== null ? ` at offset ${v.offset}` : ""}`} relationship="description">
            <span>
              {/^\d+$/.test(v.label) ? `Volume ${v.label}` : v.label}
              <span className="tree-secondary">
                {locked ? `${v.encryption === "bitlocker" ? "BitLocker" : "LUKS"}, locked`
                  : v.encryption ? `${v.encryption === "bitlocker" ? "BitLocker" : "LUKS"} → ${fsLabel(v.fs_type)}` : fsLabel(v.fs_type)} ·{" "}
                {formatBytes(v.size)}
                {openable && !v.indexed && " · not indexed"}
              </span>
            </span>
          </Tooltip>
        </TreeItemLayout>
        {browsable && open && <Tree>{renderFolders(disk, v.label, "/")}</Tree>}
      </TreeItem>
    );
  };

  const renderDisk = (d: DiskSummary) => {
    const id = diskId(d.name);
    const state = diskInfo[d.name];
    return (
      <TreeItem
        key={d.name}
        itemType="branch"
        value={id}
        className={isActive(d.name) ? "tree-active" : undefined}
      >
        <TreeItemLayout
          iconBefore={<HardDrive20Regular />}
          onClick={() => props.onOpenDisk(d.name)}
          actions={
            <ItemMenu>
              <MenuItem icon={<Info16Regular />} onClick={() => props.onOpenDisk(d.name)}>
                Open overview
              </MenuItem>
              <MenuItem icon={<ArrowClockwise16Regular />} onClick={() => props.onLoadDisk(d.name, true)}>
                Refresh
              </MenuItem>
              <MenuItem icon={<DataUsage16Regular />} onClick={() => props.onAnalyze(d.name, null, "pageranges")}>
                Page ranges…
              </MenuItem>
              <MenuDivider />
              <MenuItem icon={<Delete16Regular />} onClick={() => props.onRemoveDisk(d.name)}>
                Remove from list
              </MenuItem>
            </ItemMenu>
          }
        >
          <Tooltip content={d.description} relationship="description">
            <span>{d.name}</span>
          </Tooltip>
        </TreeItemLayout>
        {openItems.has(id) && (
          <Tree>
            {state === undefined || state === "loading" ? (
              <TreeItem itemType="leaf" value={`${id}${SEP}loading`}>
                <TreeItemLayout iconBefore={<Spinner size="extra-tiny" />}>
                  <span className="tree-hint">Opening disk…</span>
                </TreeItemLayout>
              </TreeItem>
            ) : "error" in state ? (
              <TreeItem itemType="leaf" value={`${id}${SEP}error`}>
                <TreeItemLayout iconBefore={<Warning16Regular />} onClick={() => props.onLoadDisk(d.name, true)}>
                  <span className="tree-hint" title={state.error}>
                    Can&apos;t open: {state.error}
                  </span>
                </TreeItemLayout>
              </TreeItem>
            ) : (
              state.volumes.map((v) => renderVolume(d.name, v))
            )}
          </Tree>
        )}
      </TreeItem>
    );
  };

  return (
    <nav className="sidebar" style={{ width: props.width }} aria-label="Explorer">
      <div className="pane-header">
        Explorer
        <span className="spacer" />
        <Tooltip content="Add disk" relationship="label">
          <Button size="small" appearance="subtle" icon={<Add20Regular />} onClick={props.onAddDisk} />
        </Tooltip>
        <Tooltip content="Refresh all" relationship="label">
          <Button
            size="small"
            appearance="subtle"
            icon={<ArrowClockwise20Regular />}
            onClick={() => {
              setFolders({});
              props.onReloadDisks();
            }}
          />
        </Tooltip>
      </div>
      <div className="tree-scroll">
        <Tree aria-label="Disks" size="small" openItems={openItems} onOpenChange={onOpenChange}>
          <TreeItem itemType="branch" value="root">
            <TreeItemLayout iconBefore={<ServerMultiple20Regular />}>Disks</TreeItemLayout>
            <Tree>
              {disks === null ? (
                <TreeItem itemType="leaf" value="root-loading">
                  <TreeItemLayout iconBefore={<Spinner size="extra-tiny" />}>Loading…</TreeItemLayout>
                </TreeItem>
              ) : disks.length === 0 ? (
                <TreeItem itemType="leaf" value="root-empty">
                  <TreeItemLayout iconBefore={<Add20Regular />} onClick={props.onAddDisk}>
                    <span className="tree-hint">Add a disk…</span>
                  </TreeItemLayout>
                </TreeItem>
              ) : (
                disks.map(renderDisk)
              )}
            </Tree>
          </TreeItem>
        </Tree>
      </div>
    </nav>
  );
}
