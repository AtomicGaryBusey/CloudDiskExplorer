// The Explorer tree. Like Azure Storage Explorer, disks are shown where they live:
//   Azure → tenant → subscription → resource group → Virtual machines → VM → disks and snapshots
//                                                  → Disks and snapshots
//                                                  → Storage accounts → account → container → blob
//   AWS → account → region → Instances → instance → snapshots
//                         → Volumes and snapshots
//   Google Cloud → project → zone → VM instances → instance → snapshots (read through a reader VM)
//                               → Disks and snapshots
//   Local images · Web URLs · Unplaced SAS URLs
// then, below each saved disk, its volumes, filesystem root and folders (unchanged). Saved disks are
// placed by their `placement` (GET /api/disks). With "Show all Azure resources" on, everything the
// `az login` account can see is listed too, loaded as each level is expanded, and can be opened from
// here (`cdexp azure open`). Azure returns names with varying case, so grouping ignores case.
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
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
  BoxMultiple20Regular,
  Building20Regular,
  Camera16Regular,
  Camera20Regular,
  Cloud20Regular,
  CloudArchive20Regular,
  CloudDatabase20Regular,
  Globe20Regular,
  Server20Regular,
  Cube20Regular,
  DataUsage16Regular,
  Database20Regular,
  DatabaseSearch20Regular,
  Delete16Regular,
  Desktop20Regular,
  Document20Regular,
  Filter20Regular,
  Folder20Filled,
  Folder20Regular,
  FolderOpen20Filled,
  HardDrive20Regular,
  Info16Regular,
  Key20Regular,
  Laptop20Regular,
  LockClosed20Regular,
  LockOpen16Regular,
  MoreHorizontal20Regular,
  Open16Regular,
  Pin16Regular,
  QuestionCircle20Regular,
  Search16Regular,
  ServerMultiple20Regular,
  Storage20Regular,
  Warning16Regular,
  Key16Regular,
  LockClosed16Regular,
} from "@fluentui/react-icons";
import {
  api,
  isLocked,
  type AnalysisKind,
  type AzureBlob,
  type AzureResource,
  type AzureStorageAccount,
  type AzureTenant,
  type DiskInfo,
  type DiskSummary,
  type Entry,
  type Job,
  type VolumeInfo,
  encryptionName,
} from "./api";
import { AnalyzeMenuItems } from "./AnalysisDialogs";
import { ContextMenuAt, isMenuShortcut, menuPoint, pointUnder, type MenuPoint } from "./ContextMenu";
import { displayName, formatBytes, fsLabel, printable } from "./format";
import { OpenTargetDialog, PlaceDialog, StorageKeyDialog, type OpenTarget } from "./TreeDialogs";

/** A disk that failed to open carries the server's error code too ("image_locked": an encrypted Apple disk image). */
export type DiskState = DiskInfo | { error: string; code?: string } | "loading";

interface Props {
  disks: DiskSummary[] | null;
  diskInfo: Record<string, DiskState>;
  activeLocation: { disk: string; volume?: string; path?: string } | null;
  reloadKey: number;
  onLoadDisk: (name: string, force?: boolean) => void;
  onReloadDisks: () => void;
  /** `stay`: the click was on the item's chevron, which opens the branch: a narrow window keeps the tree shown. */
  onOpenDisk: (name: string, stay?: boolean) => void;
  onOpenFolder: (disk: string, volume: string, path: string, newTab?: boolean) => void;
  onBuildIndex: (disk: string, volume: string) => void;
  onUnlock: (disk: string, volume: VolumeInfo) => void;
  onAddDisk: () => void;
  onRemoveDisk: (name: string) => void;
  /** Start an analysis: volume null for disk-level ones (page ranges). */
  onAnalyze: (disk: string, volume: VolumeInfo | null, kind: AnalysisKind) => void;
  /** An `azure open` job started from the tree; App tracks it and reloads disks when it ends. */
  onAzureJob: (job: Job) => void;
  /** Re-fetch the saved disk list (after locate, place, or tenant names became known). */
  onDisksChanged: () => void;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
  width: number;
}

type FolderState = Entry[] | "loading" | { error: string };
type Loadable<T> = T | "loading" | { error: string };
type SubData = { resources: AzureResource[]; accounts: AzureStorageAccount[]; accountsError: string | null };

const SEP = "\u0000";
const diskId = (d: string) => `d${SEP}${d}`;
const volId = (d: string, v: string) => `v${SEP}${d}${SEP}${v}`;
const folderId = (d: string, v: string, p: string) => `f${SEP}${d}${SEP}${v}${SEP}${p}`;
const nodeId = (...parts: string[]) => parts.join(SEP);

const BROWSE_KEY = "cdexp-tree-browse";
const TREE_MAX_FOLDERS = 50000; // subfolders of one folder shown in the tree; the folder view lists any number
const lc = (s: string | null | undefined) => (s ?? "").toLowerCase();
const shortGuid = (id: string) => (id.length > 9 ? `${id.slice(0, 8)}…` : id);
const byName = <T,>(key: (x: T) => string) => (a: T, b: T) =>
  key(a).localeCompare(key(b), undefined, { sensitivity: "base", numeric: true });
const isError = (x: unknown): x is { error: string } => typeof x === "object" && x !== null && "error" in x;
const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Keep one display name per case-insensitive key: the variant with lowercase letters, else the first seen. */
function better(current: string | undefined, candidate: string): string {
  if (current === undefined) return candidate;
  return !/[a-z]/.test(current) && /[a-z]/.test(candidate) ? candidate : current;
}

/** The tree's open right-click menu (which item, and where), shared with every ItemMenu without threading props. */
const TreeMenuContext = createContext<{ open: { id: string; at: MenuPoint } | null; close: () => void }>({
  open: null,
  close: () => undefined,
});

/** An item's actions: under its "..." button, and the same ones at the pointer on a right-click (Shift+F10, the
 *  Menu key) on the item itself (its layout calls the tree's openMenu(id)). */
function ItemMenu({ id, children }: { id: string; children: React.ReactNode }) {
  const { open, close } = useContext(TreeMenuContext);
  // The menus are portals, but React's events still go up to this item: without stopping them here, a click on a
  // menu entry is a click on the row too ("Open in new tab" then opened the volume twice).
  const keep = (e: React.MouseEvent) => e.stopPropagation();
  return (
    <span style={{ display: "contents" }} onClick={keep} onAuxClick={keep} onDoubleClick={keep}>
      <ItemButtonMenu>{children}</ItemButtonMenu>
      <ContextMenuAt at={open?.id === id ? open.at : null} onClose={close} label="Item actions">
        {children}
      </ContextMenuAt>
    </span>
  );
}

function ItemButtonMenu({ children }: { children: React.ReactNode }) {
  return (
    <Menu positioning="below-end">
      <MenuTrigger disableButtonEnhancement>
        <Button
          size="small"
          appearance="subtle"
          icon={<MoreHorizontal20Regular />}
          aria-label="More actions"
        />
      </MenuTrigger>
      <MenuPopover>
        <MenuList>{children}</MenuList>
      </MenuPopover>
    </Menu>
  );
}

function Hint({ value, icon, children, onClick }: { value: string; icon?: React.ReactElement; children: React.ReactNode; onClick?: () => void }) {
  return (
    <TreeItem itemType="leaf" value={value}>
      <TreeItemLayout iconBefore={icon} onClick={onClick}>
        <span className="tree-hint">{children}</span>
      </TreeItemLayout>
    </TreeItem>
  );
}

function Guid({ name, id, fallback }: { name: string | null | undefined; id: string; fallback: string }) {
  return (
    <Tooltip content={`${name ? `${name}: ` : ""}${id}`} relationship="description">
      <span>
        {name || fallback}
        {id && <span className="tree-secondary mono">{shortGuid(id)}</span>}
      </span>
    </Tooltip>
  );
}

// -- grouping ---------------------------------------------------------------------------------

/** A disk, snapshot or blob in the tree: a saved disk (expandable), or a browsed resource not saved yet. */
interface Item {
  key: string;
  label: string;
  kind: "snapshot" | "disk" | "blob";
  saved?: DiskSummary;
  resource?: AzureResource;
  blob?: AzureBlob;
}

interface AccountNode {
  name: string;
  resourceGroup: string | null;
  browsed: boolean;
  saved: DiskSummary[];
}

interface GroupNode {
  name: string;
  vms: Map<string, { name: string; items: Item[] }>;
  loose: Item[];
  accounts: Map<string, AccountNode>;
}

interface SubNode {
  id: string;
  name: string | null;
  saved: DiskSummary[];
}

interface TenantNode {
  id: string; // "" for an unknown tenant
  name: string | null;
  domain: string | null;
  subs: Map<string, SubNode>;
}

function groupOf(groups: Map<string, GroupNode>, name: string): GroupNode {
  const key = lc(name);
  let g = groups.get(key);
  if (!g) {
    g = { name, vms: new Map(), loose: [], accounts: new Map() };
    groups.set(key, g);
  } else g.name = better(g.name, name);
  return g;
}

function addItem(g: GroupNode, item: Item, vm: string | null | undefined) {
  if (vm) {
    const key = lc(vm);
    const node = g.vms.get(key) ?? { name: vm, items: [] };
    node.name = better(node.name, vm);
    node.items.push(item);
    g.vms.set(key, node);
  } else g.loose.push(item);
}

function savedItem(d: DiskSummary): Item {
  const p = d.placement!;
  return { key: `s${SEP}${d.name}`, label: d.name, kind: (p.kind ?? "snapshot") as Item["kind"], saved: d };
}

/** Resource groups of one subscription: saved disks placed there, merged with what browsing found. */
function buildGroups(saved: DiskSummary[], browse: SubData | null): Map<string, GroupNode> {
  const groups = new Map<string, GroupNode>();
  const savedById = new Map<string, DiskSummary>();
  for (const d of saved) if (d.placement?.resource_id) savedById.set(lc(d.placement.resource_id), d);
  const matched = new Set<string>();
  if (browse) {
    const diskVm = new Map<string, string>();
    for (const r of browse.resources) if (r.kind === "disk" && r.vm) diskVm.set(lc(r.name), r.vm);
    for (const r of browse.resources) {
      const g = groupOf(groups, r.resourceGroup);
      const vm = r.kind === "disk" ? r.vm : r.source ? diskVm.get(lc(r.source)) : null;
      const s = savedById.get(lc(r.id));
      if (s) matched.add(s.name);
      addItem(g, { key: s ? `s${SEP}${s.name}` : `r${SEP}${lc(r.id)}`, label: s ? s.name : r.name, kind: r.kind, saved: s, resource: r }, vm);
    }
    for (const a of browse.accounts) {
      const g = groupOf(groups, a.resourceGroup);
      const key = lc(a.name);
      const node = g.accounts.get(key) ?? { name: a.name, resourceGroup: a.resourceGroup, browsed: true, saved: [] };
      node.browsed = true;
      g.accounts.set(key, node);
    }
  }
  for (const d of saved) {
    if (matched.has(d.name)) continue;
    const p = d.placement!;
    if (p.kind === "blob") {
      const account = p.storage_account ?? "?";
      // A located blob has its group; find the account wherever browsing put it, else under its group.
      let node: AccountNode | undefined;
      for (const g of groups.values()) node ??= g.accounts.get(lc(account));
      if (!node) {
        const g = groupOf(groups, p.resource_group ?? "(resource group unknown)");
        node = { name: account, resourceGroup: p.resource_group ?? null, browsed: false, saved: [] };
        g.accounts.set(lc(account), node);
      }
      node.saved.push(d);
      continue;
    }
    addItem(groupOf(groups, p.resource_group ?? "(resource group unknown)"), savedItem(d), p.vm);
  }
  return groups;
}

// -- component ------------------------------------------------------------------------------

/** An image or archive opened inside another (inner:OUTER#VOLUME:PATH, the open-inner route): its file's name and where
 *  it was, for the tree, as its saved name is only a hash ("inner-1a2b..."). Null for any other disk. */
export function innerLabel(description: string): string | null {
  if (!description.startsWith("inner:")) return null;
  const cut = description.lastIndexOf("#");
  if (cut < 0) return null;
  const outer = description.slice("inner:".length, cut);
  const where = description.slice(cut + 1);
  const path = where.includes(":") ? where.slice(where.indexOf(":") + 1) : where;
  const base = (p: string) => p.slice(Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\")) + 1) || p;
  const from = outer.startsWith("inner:") ? base(outer.slice(outer.lastIndexOf("#") + 1)) : outer;
  return `${base(path)} (inside ${from})`;
}

export function ExplorerTree(props: Props) {
  const { disks, diskInfo, activeLocation } = props;
  const [openItems, setOpenItems] = useState<Set<string>>(new Set(["azure", "local", "web", "unplaced", "other"]));
  // The right-click menu: which item it belongs to and where it opened (an item's ItemMenu shows it).
  const [menu, setMenu] = useState<{ id: string; at: MenuPoint } | null>(null);
  const openMenu = (id: string) => (e: React.MouseEvent) => setMenu({ id, at: menuPoint(e) });
  // Shift+F10 on a focused tree item (the Menu key arrives as a contextmenu event and goes through openMenu).
  // Enter on a tree item does what a click on its row does (a disk's or a volume's tab opens, and it expands or
  // collapses as a click makes it); Fluent's own Enter only toggles it. The arrow keys stay the tree's. Taken on the
  // way down, before Fluent's handler; keys on the buttons and menus inside an item are left alone.
  const onTreeEnter = (e: React.KeyboardEvent) => {
    const item = e.target as Element;
    if (e.key !== "Enter" || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return;
    if (item.getAttribute("role") !== "treeitem") return;
    const row = item.querySelector<HTMLElement>(":scope > .fui-TreeItemLayout");
    if (!row) return;
    e.preventDefault();
    e.stopPropagation();
    if (!e.repeat) row.click();
  };
  const onTreeKey = (e: React.KeyboardEvent) => {
    if (!isMenuShortcut(e)) return;
    const item = (e.target as Element).closest("[role=treeitem]");
    const id = item?.getAttribute("data-fui-tree-item-value");
    const at = pointUnder(item?.firstElementChild ?? item);
    if (id && at) {
      e.preventDefault();
      setMenu({ id, at });
    }
  };
  const menuContext = useMemo(() => ({ open: menu, close: () => setMenu(null) }), [menu]);
  const [folders, setFolders] = useState<Record<string, FolderState>>({});
  const [folderMore, setFolderMore] = useState<Record<string, boolean>>({});
  const [browseAll, setBrowseAll] = useState(() => localStorage.getItem(BROWSE_KEY) !== "added");
  const [tenants, setTenants] = useState<Loadable<AzureTenant[]> | undefined>(undefined);
  const [subData, setSubData] = useState<Record<string, Loadable<SubData>>>({});
  const [containers, setContainers] = useState<Record<string, Loadable<string[]>>>({});
  const [blobs, setBlobs] = useState<Record<string, Loadable<AzureBlob[]>>>({});
  const [dialog, setDialog] = useState<
    | { kind: "open"; target: OpenTarget }
    | { kind: "place"; disk: string }
    | { kind: "key"; account: string; subscription: string }
    | null
  >(null);
  // Storage accounts whose secondary key the server holds this session (lower case; never the key itself).
  const [heldKeys, setHeldKeys] = useState<Set<string>>(new Set());
  useEffect(() => {
    api.storageKeys().then((names) => setHeldKeys(new Set(names)), () => undefined);
  }, []);
  const located = useRef(new Set<string>());
  const { onDisksChanged, notify } = props;

  // Index builds or refreshes invalidate the folder cache; reload whatever is open.
  useEffect(() => {
    setFolders({});
  }, [props.reloadKey]);

  const toggleBrowse = () =>
    setBrowseAll((b) => {
      localStorage.setItem(BROWSE_KEY, b ? "added" : "all");
      return !b;
    });

  const loadFolder = useCallback(async (disk: string, volume: string, path: string) => {
    const id = folderId(disk, volume, path);
    setFolders((f) => ({ ...f, [id]: "loading" }));
    try {
      // Folders come first in a listing: read pages until one holds a file (or there are no more), so a folder
      // with more than one page of subfolders shows them all, up to TREE_MAX_FOLDERS.
      const dirs: Entry[] = [];
      let more = true;
      while (more && dirs.length < TREE_MAX_FOLDERS) {
        const page = await api.ls(disk, volume, path, false, dirs.length);
        const pageDirs = page.entries.filter((r) => r.kind === "dir");
        dirs.push(...pageDirs);
        more = page.more && pageDirs.length === page.entries.length && page.entries.length > 0;
      }
      setFolderMore((m) => ({ ...m, [id]: more }));
      setFolders((f) => ({ ...f, [id]: dirs }));
    } catch (e) {
      setFolders((f) => ({ ...f, [id]: { error: errorText(e) } }));
    }
  }, []);

  // -- Azure browsing ------------------------------------------------------------------------

  const loadTenants = useCallback(async () => {
    setTenants("loading");
    try {
      setTenants(await api.azureTenants());
      // The server fills tenant and subscription names into placements from this same call.
      onDisksChanged();
    } catch (e) {
      setTenants({ error: errorText(e) });
    }
  }, [onDisksChanged]);

  // Blob SAS URLs not yet located in a subscription: locate each once, when az is known to work.
  useEffect(() => {
    if (!Array.isArray(tenants) || !disks) return;
    const pending = disks.filter(
      (d) => d.placement?.cloud === "azure" && d.placement.kind === "blob" && !d.placement.subscription_id && !located.current.has(d.name),
    );
    if (!pending.length) return;
    pending.forEach((d) => located.current.add(d.name));
    Promise.allSettled(pending.map((d) => api.locateDisk(d.name))).then((results) => {
      if (results.some((r) => r.status === "fulfilled")) onDisksChanged();
    });
  }, [tenants, disks, onDisksChanged]);

  const loadSub = useCallback(async (sub: string) => {
    setSubData((s) => ({ ...s, [sub]: "loading" }));
    const [resources, accounts] = await Promise.allSettled([api.azureResources(sub), api.azureStorageAccounts(sub)]);
    setSubData((s) => ({
      ...s,
      [sub]:
        resources.status === "rejected"
          ? { error: errorText(resources.reason) }
          : {
              resources: resources.value,
              accounts: accounts.status === "fulfilled" ? accounts.value : [],
              accountsError: accounts.status === "rejected" ? errorText(accounts.reason) : null,
            },
    }));
  }, []);

  const loadContainers = useCallback(async (sub: string, account: string) => {
    const key = nodeId(sub, lc(account));
    setContainers((c) => ({ ...c, [key]: "loading" }));
    try {
      const names = await api.azureContainers(sub, account);
      setContainers((c) => ({ ...c, [key]: names }));
    } catch (e) {
      setContainers((c) => ({ ...c, [key]: { error: errorText(e) } }));
    }
  }, []);

  const loadBlobs = useCallback(async (sub: string, account: string, container: string) => {
    const key = nodeId(sub, lc(account), container);
    setBlobs((b) => ({ ...b, [key]: "loading" }));
    try {
      const list = await api.azureBlobs(sub, account, container);
      setBlobs((b) => ({ ...b, [key]: list }));
    } catch (e) {
      setBlobs((b) => ({ ...b, [key]: { error: errorText(e) } }));
    }
  }, []);

  // After a key is taken or forgotten, list the account (and every container already listed) again.
  const reloadAccount = (sub: string, account: string) => {
    const prefix = nodeId(sub, lc(account));
    loadContainers(sub, account);
    for (const key of Object.keys(blobs))
      if (key.startsWith(prefix + SEP)) loadBlobs(sub, account, key.slice(prefix.length + SEP.length));
  };

  const browsing = browseAll && Array.isArray(tenants);

  const onOpenChange = (_: unknown, data: TreeOpenChangeData) => {
    const id = String(data.value);
    setOpenItems(new Set([...data.openItems].map(String)));
    if (!data.open) return;
    const [kind, a, b, c] = id.split(SEP);
    if (kind === "d" && !(a in diskInfo)) props.onLoadDisk(a);
    if (kind === "f" && !(id in folders)) loadFolder(a, b, c);
    if (kind === "v" && !(folderId(a, b, "/") in folders)) loadFolder(a, b, "/");
    if (kind === "azure" && (tenants === undefined || isError(tenants))) loadTenants();
    if (kind === "S" && browsing && (subData[a] === undefined || isError(subData[a]))) loadSub(a);
    if (kind === "AC" && browsing && containers[nodeId(a, lc(b))] === undefined) loadContainers(a, b);
    if (kind === "CT" && browsing && blobs[nodeId(a, lc(b), c)] === undefined) loadBlobs(a, b, c);
  };

  // The Azure root starts open: fetch tenants once at start (az not signed in just shows a hint).
  useEffect(() => {
    if (tenants === undefined && openItems.has("azure")) loadTenants();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Nodes already open when browsing becomes possible (toggle on, or tenants arrived): subscriptions, and storage
  // accounts and containers too, which otherwise stayed "Loading…" for good (the engineering review's D-818)
  useEffect(() => {
    if (!browsing) return;
    for (const id of openItems) {
      const [kind, a, b, c] = id.split(SEP);
      if (kind === "S" && subData[a] === undefined) loadSub(a);
      if (kind === "AC" && containers[nodeId(a, lc(b))] === undefined) loadContainers(a, b);
      if (kind === "CT" && blobs[nodeId(a, lc(b), c)] === undefined) loadBlobs(a, b, c);
    }
  }, [browsing, openItems, subData, containers, blobs, loadSub, loadContainers, loadBlobs]);

  // -- saved disks grouped by placement --------------------------------------------------------

  const grouped = useMemo(() => {
    const local: DiskSummary[] = [];
    const aws: DiskSummary[] = [];
    const gcp: DiskSummary[] = [];
    const unplaced: DiskSummary[] = [];
    const web: DiskSummary[] = [];
    const other: DiskSummary[] = [];
    const unlocated: DiskSummary[] = [];
    const bySub = new Map<string, DiskSummary[]>();
    for (const d of disks ?? []) {
      const p = d.placement;
      if (!p) other.push(d);
      else if (p.cloud === "local") local.push(d);
      else if (p.cloud === "aws") aws.push(d);
      else if (p.cloud === "gcp") gcp.push(d);
      else if (p.cloud === "unplaced") unplaced.push(d);
      else if (p.cloud === "web") web.push(d);
      else if (p.subscription_id) {
        const key = lc(p.subscription_id);
        bySub.set(key, [...(bySub.get(key) ?? []), d]);
      } else unlocated.push(d);
    }
    const sort = byName<DiskSummary>((d) => d.name);
    return { local: local.sort(sort), aws: aws.sort(sort), gcp: gcp.sort(sort), unplaced: unplaced.sort(sort), web: web.sort(sort), other: other.sort(sort), unlocated: unlocated.sort(sort), bySub };
  }, [disks]);

  /** Tenants → subscriptions, from az (when signed in) merged with the saved placements. */
  const tenantNodes = useMemo(() => {
    const out = new Map<string, TenantNode>();
    const subTenant = new Map<string, string>();
    const tenant = (id: string, name: string | null, domain: string | null) => {
      const key = lc(id);
      const node = out.get(key) ?? { id, name, domain, subs: new Map() };
      node.name ??= name;
      node.domain ??= domain;
      out.set(key, node);
      return node;
    };
    const showAll = browseAll && Array.isArray(tenants);
    if (Array.isArray(tenants)) {
      for (const t of tenants)
        for (const s of t.subscriptions) {
          subTenant.set(lc(s.id), t.id);
          if (showAll) tenant(t.id, t.name, t.domain).subs.set(lc(s.id), { id: s.id, name: s.name, saved: [] });
        }
    }
    for (const [subKey, saved] of grouped.bySub) {
      const p = saved[0].placement!;
      const tenantId = p.tenant_id ?? subTenant.get(subKey) ?? "";
      const az = Array.isArray(tenants) ? tenants.find((t) => lc(t.id) === lc(tenantId)) : undefined;
      const t = tenant(tenantId, p.tenant_name ?? az?.name ?? null, az?.domain ?? null);
      const azSub = az?.subscriptions.find((s) => lc(s.id) === subKey);
      const node = t.subs.get(subKey) ?? { id: p.subscription_id!, name: p.subscription_name ?? azSub?.name ?? null, saved: [] };
      node.name ??= p.subscription_name ?? azSub?.name ?? null;
      node.saved = saved;
      t.subs.set(subKey, node);
    }
    return [...out.values()].sort(byName<TenantNode>((t) => t.name ?? (t.id || "~")));
  }, [tenants, grouped, browseAll]);

  // -- rendering: volumes and folders (unchanged) ----------------------------------------------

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
    const moreHint = folderMore[folderId(disk, volume, path)] ? (
      <TreeItem itemType="leaf" value={`${folderId(disk, volume, path)}${SEP}more`}>
        <TreeItemLayout iconBefore={<Warning16Regular />} onClick={() => props.onOpenFolder(disk, volume, path)}>
          <span className="tree-hint">
            More than {TREE_MAX_FOLDERS.toLocaleString()} subfolders: open this folder to list them all
          </span>
        </TreeItemLayout>
      </TreeItem>
    ) : null;
    const items = state.map((entry) => {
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
            onContextMenu={openMenu(id)}
            actions={
              <ItemMenu id={id}>
                <MenuItem icon={<Open16Regular />} onClick={() => props.onOpenFolder(disk, volume, entry.path, true)}>
                  Open in new tab
                </MenuItem>
              </ItemMenu>
            }
          >
            <bdi dir="ltr">{displayName(entry.name)}</bdi>
          </TreeItemLayout>
          {open && <Tree>{renderFolders(disk, volume, entry.path)}</Tree>}
        </TreeItem>
      );
    });
    return moreHint ? [...items, moreHint] : items;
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
          onContextMenu={openMenu(id)}
          actions={
            <ItemMenu id={id}>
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
                    <MenuItem icon={<Beaker16Regular />}>Analyze</MenuItem>
                  </MenuTrigger>
                  <MenuPopover>
                    <MenuList>
                      <AnalyzeMenuItems fsType={v.fs_type} disabled={!v.indexed || !openable}
                                        onPick={(kind) => props.onAnalyze(disk, v, kind)} />
                    </MenuList>
                  </MenuPopover>
                </Menu>
              )}
            </ItemMenu>
          }
        >
          <Tooltip content={`${printable(v.description)}${v.offset !== null ? ` at offset ${v.offset}` : ""}`} relationship="description">
            <span>
              {/^\d+$/.test(v.label) ? `Volume ${v.label}` : printable(v.label)}
              <span className="tree-secondary">
                {locked ? `${encryptionName(v.encryption)}, locked`
                  : v.encryption === "archive" ? `${fsLabel(v.fs_type)}, password-protected`
                  : v.encryption === "apfs" ? `${fsLabel(v.fs_type)}, FileVault`
                  : v.encryption ? `${encryptionName(v.encryption)} → ${fsLabel(v.fs_type)}` : fsLabel(v.fs_type)} ·{" "}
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

  /** A saved disk: expands to its volumes. `secondary` says what it is in Azure when that differs from its name. */
  const renderDisk = (d: DiskSummary, icon?: React.ReactElement, secondary?: string | null) => {
    secondary = secondary ?? innerLabel(d.description);
    const id = diskId(d.name);
    const state = diskInfo[d.name];
    const p = d.placement;
    return (
      <TreeItem
        key={id}
        itemType="branch"
        value={id}
        className={isActive(d.name) ? "tree-active" : undefined}
      >
        <TreeItemLayout
          iconBefore={icon ?? <HardDrive20Regular />}
          onClick={(e: React.MouseEvent) =>
            props.onOpenDisk(d.name, !!(e.target as Element).closest(".fui-TreeItemLayout__expandIcon"))
          }
          onContextMenu={openMenu(id)}
          actions={
            <ItemMenu id={id}>
              <MenuItem icon={<Info16Regular />} onClick={() => props.onOpenDisk(d.name)}>
                Open overview
              </MenuItem>
              <MenuItem icon={<ArrowClockwise16Regular />} onClick={() => props.onLoadDisk(d.name, true)}>
                Refresh
              </MenuItem>
              <MenuItem icon={<DataUsage16Regular />} onClick={() => props.onAnalyze(d.name, null, "check-disk")}>
                Check disk…
              </MenuItem>
              {typeof state === "object" && "evidence" in state && (state.evidence ?? []).length > 0 && (
                <MenuItem icon={<DataUsage16Regular />} onClick={() => props.onAnalyze(d.name, null, "check-image")}>
                  Check image…
                </MenuItem>
              )}
              <MenuItem icon={<DataUsage16Regular />} onClick={() => props.onAnalyze(d.name, null, "carve")}>
                Carve pictures…
              </MenuItem>
              <MenuItem icon={<DataUsage16Regular />} onClick={() => props.onAnalyze(d.name, null, "pageranges")}>
                Page ranges…
              </MenuItem>
              {p?.cloud === "unplaced" && (
                <MenuItem icon={<Pin16Regular />} onClick={() => setDialog({ kind: "place", disk: d.name })}>
                  Place…
                </MenuItem>
              )}
              {p?.cloud === "azure" && p.kind === "blob" && !p.subscription_id && (
                <MenuItem
                  icon={<Search16Regular />}
                  onClick={() =>
                    api.locateDisk(d.name).then(
                      () => {
                        notify(`Located ${d.name}`, "success");
                        onDisksChanged();
                      },
                      (e) => notify(`Could not locate ${d.name}: ${errorText(e)}`, "error"),
                    )
                  }
                >
                  Locate in Azure
                </MenuItem>
              )}
              <MenuDivider />
              <MenuItem icon={<Delete16Regular />} onClick={() => props.onRemoveDisk(d.name)}>
                Remove from list
              </MenuItem>
            </ItemMenu>
          }
        >
          <Tooltip content={secondary ? `${secondary} (saved as ${d.name}). ${d.description}` : d.description} relationship="description">
            {/* What it is in Azure first, the saved name after it, dimmed: the tree reads like Azure. */}
            <span className="tree-label">
              {secondary ?? d.name}
              {secondary && <span className="tree-secondary">{d.name}</span>}
            </span>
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
            ) : "error" in state && state.code === "image_locked" ? (
              <TreeItem itemType="leaf" value={`${id}${SEP}error`}>
                <TreeItemLayout iconBefore={<LockClosed16Regular className="icon-locked" />}>
                  <span className="tree-hint" title={state.error}>
                    Locked: enter the image&apos;s password on the disk&apos;s page
                  </span>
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

  // -- rendering: Azure ------------------------------------------------------------------------

  const kindIcon = (kind: Item["kind"]) =>
    kind === "snapshot" ? <Camera20Regular /> : kind === "blob" ? <Document20Regular /> : <HardDrive20Regular />;

  /** A browsed resource that is not a saved disk yet: dimmed, with Open… or Snapshot and open…. */
  const renderBrowsed = (item: Item, sub: string, target: OpenTarget) => {
    const r = item.resource;
    const open = () => setDialog({ kind: "open", target });
    const verb = item.kind === "disk" ? "Snapshot and open…" : "Open…";
    const details = r
      ? [r.kind, r.osType, r.sizeGb ? `${r.sizeGb} GB` : null, r.state, r.source ? `from ${r.source}` : null, r.warning]
          .filter(Boolean)
          .join(" · ")
      : item.blob
        ? [item.blob.type, item.blob.size !== null ? formatBytes(item.blob.size) : null].filter(Boolean).join(" · ")
        : "";
    return (
      <TreeItem key={item.key} itemType="leaf" value={nodeId("R", sub, item.key)} className="tree-dim">
        <TreeItemLayout
          iconBefore={kindIcon(item.kind)}
          onDoubleClick={open}
          onContextMenu={openMenu(nodeId("R", sub, item.key))}
          actions={
            <ItemMenu id={nodeId("R", sub, item.key)}>
              <MenuItem icon={item.kind === "disk" ? <Camera16Regular /> : <Open16Regular />} onClick={open}>
                {verb}
              </MenuItem>
            </ItemMenu>
          }
        >
          <Tooltip content={`${details}${details ? " · " : ""}not opened yet: ${verb.replace("…", "")} from the … menu`} relationship="description">
            <span>
              {item.label}
              {r?.warning && <Warning16Regular className="icon-locked" aria-label={r.warning} style={{ marginLeft: 4 }} />}
            </span>
          </Tooltip>
        </TreeItemLayout>
      </TreeItem>
    );
  };

  const renderItem = (item: Item, sub: string) => {
    if (item.saved) {
      const p = item.saved.placement;
      const inAzure = item.resource?.name ?? p?.resource_name ?? p?.blob ?? null;
      return renderDisk(item.saved, kindIcon(item.kind), inAzure && inAzure !== item.saved.name ? inAzure : item.kind);
    }
    const r = item.resource!;
    return renderBrowsed(item, sub, { kind: r.kind, target: r.id, label: r.name, subscription: sub });
  };

  const branch = (value: string, icon: React.ReactElement, label: React.ReactNode, children: () => React.ReactNode, actions?: React.ReactElement) => (
    <TreeItem key={value} itemType="branch" value={value}>
      <TreeItemLayout iconBefore={icon} actions={actions} onContextMenu={actions ? openMenu(value) : undefined}>
        {label}
      </TreeItemLayout>
      {openItems.has(value) && <Tree>{children()}</Tree>}
    </TreeItem>
  );

  const loadState = (
    state: Loadable<unknown> | undefined,
    value: string,
    retry: () => void,
    needsKey?: () => void,
  ): React.ReactNode | null => {
    if (state === undefined || state === "loading")
      return <Hint value={`${value}${SEP}loading`} icon={<Spinner size="extra-tiny" />}>Loading…</Hint>;
    if (isError(state)) {
      // No blob data role: offer the account's secondary access key instead of a bare retry.
      if (needsKey && state.error.includes("no_data_role"))
        return (
          <Hint value={`${value}${SEP}error`} icon={<Key16Regular />} onClick={needsKey}>
            <span title={state.error.replace(/ \(no_data_role\)/, "")}>
              No blob data role for your sign-in here. Click to use the account&apos;s secondary access key…
            </span>
          </Hint>
        );
      return (
        <Hint value={`${value}${SEP}error`} icon={<Warning16Regular />} onClick={retry}>
          {state.error} (click to retry)
        </Hint>
      );
    }
    return null;
  };

  const renderContainer = (sub: string, account: string, container: string, saved: DiskSummary[], browse: boolean) => {
    const value = nodeId("CT", sub, account, container);
    return branch(value, <BoxMultiple20Regular />, container, () => {
      const key = nodeId(sub, lc(account), container);
      const savedByBlob = new Map(saved.map((d) => [d.placement?.blob ?? d.name, d]));
      const items: React.ReactNode[] = [];
      const shown = new Set<string>();
      if (browse) {
        const state = blobs[key];
        const pending = loadState(state, value, () => loadBlobs(sub, account, container), () =>
          setDialog({ kind: "key", account, subscription: sub }),
        );
        if (pending) items.push(pending);
        else
          for (const b of [...(state as AzureBlob[])].sort(byName<AzureBlob>((x) => x.name))) {
            const s = savedByBlob.get(b.name);
            shown.add(b.name);
            items.push(
              s
                ? renderDisk(s, <Document20Regular />, b.name !== s.name ? b.name : "blob")
                : renderBrowsed({ key: `b${SEP}${b.name}`, label: b.name, kind: "blob", blob: b }, sub, {
                    kind: "blob",
                    target: `${account}/${container}/${b.name}`,
                    label: b.name,
                    subscription: sub,
                  }),
            );
          }
      }
      for (const d of saved.filter((x) => !shown.has(x.placement?.blob ?? x.name)).sort(byName<DiskSummary>((x) => x.name)))
        items.push(renderDisk(d, <Document20Regular />, d.placement?.blob && d.placement.blob !== d.name ? d.placement.blob : "blob"));
      if (!items.length) items.push(<Hint key="none" value={`${value}${SEP}none`}>No page blobs or disk images</Hint>);
      return items;
    });
  };

  const renderAccount = (sub: string, a: AccountNode, browse: boolean) => {
    const value = nodeId("AC", sub, a.name);
    const held = heldKeys.has(lc(a.name));
    return branch(
      value,
      <Storage20Regular />,
      <span className="tree-label">
        {a.name}
        {held && <span className="tree-secondary">secondary key</span>}
      </span>,
      () => {
        const savedByContainer = new Map<string, DiskSummary[]>();
        for (const d of a.saved) {
          const c = d.placement?.container ?? "?";
          savedByContainer.set(c, [...(savedByContainer.get(c) ?? []), d]);
        }
        const names = new Set(savedByContainer.keys());
        const items: React.ReactNode[] = [];
        if (browse && a.browsed) {
          const state = containers[nodeId(sub, lc(a.name))];
          const pending = loadState(state, value, () => loadContainers(sub, a.name), () =>
            setDialog({ kind: "key", account: a.name, subscription: sub }),
          );
          if (pending) items.push(pending);
          else (state as string[]).forEach((c) => names.add(c));
        }
        for (const c of [...names].sort(byName<string>((x) => x)))
          items.push(renderContainer(sub, a.name, c, savedByContainer.get(c) ?? [], browse && a.browsed));
        if (!items.length) items.push(<Hint key="none" value={`${value}${SEP}none`}>No containers</Hint>);
        return items;
      },
      sub ? (
        <ItemMenu id={value}>
          {held ? (
            <MenuItem
              icon={<Key16Regular />}
              onClick={() =>
                api.forgetStorageKey(a.name).then(() => {
                  setHeldKeys((s) => new Set([...s].filter((x) => x !== lc(a.name))));
                  reloadAccount(sub, a.name);
                  notify(`Forgot the secondary key of ${a.name}`, "info");
                })
              }
            >
              Forget the secondary key
            </MenuItem>
          ) : (
            <MenuItem icon={<Key16Regular />} onClick={() => setDialog({ kind: "key", account: a.name, subscription: sub })}>
              Use the secondary access key…
            </MenuItem>
          )}
        </ItemMenu>
      ) : undefined,
    );
  };

  const renderGroup = (sub: string, g: GroupNode, browse: boolean) => {
    const value = nodeId("G", sub, lc(g.name));
    return branch(value, <Cube20Regular />, g.name, () => {
      const out: React.ReactNode[] = [];
      const items = (list: Item[]) => [...list].sort(byName<Item>((i) => i.label)).map((i) => renderItem(i, sub));
      if (g.vms.size)
        out.push(
          branch(nodeId("VMS", sub, lc(g.name)), <ServerMultiple20Regular />, "Virtual machines", () =>
            [...g.vms.values()]
              .sort(byName<{ name: string }>((v) => v.name))
              .map((vm) => branch(nodeId("VM", sub, lc(g.name), lc(vm.name)), <Desktop20Regular />, vm.name, () => items(vm.items))),
          ),
        );
      if (g.loose.length)
        out.push(branch(nodeId("DS", sub, lc(g.name)), <Camera20Regular />, "Disks and snapshots", () => items(g.loose)));
      if (g.accounts.size)
        out.push(
          branch(nodeId("SA", sub, lc(g.name)), <Storage20Regular />, "Storage accounts", () =>
            [...g.accounts.values()].sort(byName<AccountNode>((a) => a.name)).map((a) => renderAccount(sub, a, browse)),
          ),
        );
      if (!out.length) out.push(<Hint key="none" value={`${value}${SEP}none`}>No disks, snapshots or storage accounts</Hint>);
      return out;
    });
  };

  const renderSub = (s: SubNode) => {
    const sub = s.id;
    const value = nodeId("S", sub);
    return branch(value, <Key20Regular />, <Guid name={s.name} id={sub} fallback="Subscription" />, () => {
      const state = subData[sub];
      let browse: SubData | null = null;
      const out: React.ReactNode[] = [];
      if (browsing) {
        const pending = loadState(state, value, () => loadSub(sub));
        if (pending) out.push(pending);
        else browse = state as SubData;
      }
      const groups = buildGroups(s.saved, browse);
      for (const g of [...groups.values()].sort(byName<GroupNode>((x) => x.name))) out.push(renderGroup(sub, g, !!browse));
      if (browse?.accountsError)
        out.push(
          <Hint key="acct-error" value={`${value}${SEP}acct-error`} icon={<Warning16Regular />}>
            Storage accounts not listed: {browse.accountsError}
          </Hint>,
        );
      if (!out.length) out.push(<Hint key="none" value={`${value}${SEP}none`}>Nothing here</Hint>);
      return out;
    });
  };

  const renderAzure = () => {
    const out: React.ReactNode[] = [];
    if (tenants === "loading") out.push(<Hint key="loading" value="azure-loading" icon={<Spinner size="extra-tiny" />}>Loading tenants…</Hint>);
    if (isError(tenants))
      out.push(
        <Hint key="signin" value="azure-signin" icon={<Info16Regular />} onClick={loadTenants}>
          Sign in with `az login` to browse (click to retry)
        </Hint>,
      );
    for (const t of tenantNodes)
      out.push(
        branch(
          nodeId("T", t.id || "unknown"),
          <Building20Regular />,
          t.id ? <Guid name={t.name} id={t.id} fallback="Tenant" /> : "Unknown tenant",
          () => [...t.subs.values()].sort(byName<SubNode>((s) => s.name ?? s.id)).map(renderSub),
        ),
      );
    if (grouped.unlocated.length) {
      // Blob SAS URLs whose subscription is not known yet: by storage account and container.
      const accounts = new Map<string, AccountNode>();
      for (const d of grouped.unlocated) {
        const name = d.placement?.storage_account ?? "?";
        const node = accounts.get(lc(name)) ?? { name, resourceGroup: null, browsed: false, saved: [] };
        node.saved.push(d);
        accounts.set(lc(name), node);
      }
      out.push(
        branch("N", <Storage20Regular />, "Storage accounts not located yet", () =>
          [...accounts.values()].sort(byName<AccountNode>((a) => a.name)).map((a) => renderAccount("", a, false)),
        ),
      );
    }
    if (!out.length) out.push(<Hint key="empty" value="azure-empty">No Azure disks added</Hint>);
    return out;
  };

  /** Saved EBS snapshots: account → region → (Instances → instance | Volumes and snapshots). */
  const renderAws = () => {
    const tree = new Map<string, Map<string, DiskSummary[]>>();
    for (const d of grouped.aws) {
      const p = d.placement!;
      const account = p.account ?? "";
      const region = p.region ?? "";
      const regions = tree.get(account) ?? new Map<string, DiskSummary[]>();
      regions.set(region, [...(regions.get(region) ?? []), d]);
      tree.set(account, regions);
    }
    const label = (d: DiskSummary) => {
      const p = d.placement!;
      return p.resource_name ? `${p.resource_name} (${p.resource_id})` : p.resource_id ?? d.name;
    };
    return [...tree.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([account, regions]) =>
        branch(`aws${SEP}${account}`, <Building20Regular />, account ? `Account ${account}` : "Account not known", () =>
          [...regions.entries()]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([region, list]) => {
              const base = `aws${SEP}${account}${SEP}${region}`;
              const byInstance = new Map<string, DiskSummary[]>();
              const loose: DiskSummary[] = [];
              for (const d of list) {
                const instance = d.placement!.instance;
                if (instance) byInstance.set(instance, [...(byInstance.get(instance) ?? []), d]);
                else loose.push(d);
              }
              return branch(base, <Globe20Regular />, region || "Region not known", () => [
                byInstance.size > 0 &&
                  branch(`${base}${SEP}I`, <Server20Regular />, "Instances", () =>
                    [...byInstance.entries()]
                      .sort(([a], [b]) => a.localeCompare(b))
                      .map(([instance, disks]) => {
                        const name = disks[0].placement!.instance_name;
                        return branch(`${base}${SEP}I${SEP}${instance}`, <Desktop20Regular />, name ? `${name} (${instance})` : instance, () =>
                          disks.map((d) => renderDisk(d, <Camera20Regular />, label(d))),
                        );
                      }),
                  ),
                loose.length > 0 &&
                  branch(`${base}${SEP}V`, <BoxMultiple20Regular />, "Volumes and snapshots", () =>
                    loose.map((d) => renderDisk(d, <Camera20Regular />, label(d))),
                  ),
              ]);
            }),
        ),
      );
  };

  /** Google Cloud snapshots read through a reader VM: project → zone → (VM instances → VM | Disks and snapshots). */
  const renderGcp = () => {
    const tree = new Map<string, Map<string, DiskSummary[]>>();
    for (const d of grouped.gcp) {
      const p = d.placement!;
      const zones = tree.get(p.project ?? "") ?? new Map<string, DiskSummary[]>();
      zones.set(p.zone ?? "", [...(zones.get(p.zone ?? "") ?? []), d]);
      tree.set(p.project ?? "", zones);
    }
    return [...tree.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([project, zones]) =>
        branch(`gcp${SEP}${project}`, <Building20Regular />, project || "Project not known", () =>
          [...zones.entries()]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([zone, list]) => {
              const base = `gcp${SEP}${project}${SEP}${zone}`;
              const byVm = new Map<string, DiskSummary[]>();
              const loose: DiskSummary[] = [];
              for (const d of list) {
                const vm = d.placement!.instance;
                if (vm) byVm.set(vm, [...(byVm.get(vm) ?? []), d]);
                else loose.push(d);
              }
              const label = (d: DiskSummary) => d.placement!.resource_name ?? d.name;
              return branch(base, <Globe20Regular />, zone || "Zone not known", () => [
                byVm.size > 0 &&
                  branch(`${base}${SEP}I`, <Server20Regular />, "VM instances", () =>
                    [...byVm.entries()]
                      .sort(([a], [b]) => a.localeCompare(b))
                      .map(([vm, disks]) =>
                        branch(`${base}${SEP}I${SEP}${vm}`, <Desktop20Regular />, vm, () =>
                          disks.map((d) => renderDisk(d, <Camera20Regular />, label(d))),
                        ),
                      ),
                  ),
                loose.length > 0 &&
                  branch(`${base}${SEP}V`, <BoxMultiple20Regular />, "Disks and snapshots", () =>
                    loose.map((d) => renderDisk(d, <Camera20Regular />, label(d))),
                  ),
              ]);
            }),
        ),
      );
  };

  const root = (value: string, icon: React.ReactElement, label: string, list: DiskSummary[], diskIcon: React.ReactElement) =>
    list.length > 0 && branch(value, icon, label, () => list.map((d) => renderDisk(d, diskIcon)));

  return (
    <TreeMenuContext.Provider value={menuContext}>
    <nav className="sidebar" style={{ width: props.width }} aria-label="Explorer" onKeyDownCapture={onTreeEnter} onKeyDown={onTreeKey}>
      <div className="pane-header">
        Explorer
        <span className="spacer" />
        <Tooltip content={browseAll ? "Showing all Azure resources; click to show only added disks" : "Showing only added disks; click to show all Azure resources"} relationship="label">
          <Button
            size="small"
            appearance={browseAll ? "subtle" : "primary"}
            icon={<Filter20Regular />}
            aria-pressed={!browseAll}
            onClick={toggleBrowse}
          />
        </Tooltip>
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
              setSubData({});
              setContainers({});
              setBlobs({});
              props.onReloadDisks();
              if (openItems.has("azure")) loadTenants();
            }}
          />
        </Tooltip>
      </div>
      <div className="tree-scroll">
        <Tree aria-label="Disks" size="small" openItems={openItems} onOpenChange={onOpenChange}>
          {disks === null ? (
            <Hint value="root-loading" icon={<Spinner size="extra-tiny" />}>Loading…</Hint>
          ) : (
            <>
              {branch("azure", <Cloud20Regular />, "Azure", renderAzure)}
              {/* always shown, as Azure is: a cloud with nothing added says so and where to add from */}
              {branch("aws", <CloudArchive20Regular />, "AWS", () =>
                grouped.aws.length > 0 ? renderAws() : <Hint value="aws-empty">No AWS snapshots added: browse them in the AWS view (left rail)</Hint>)}
              {branch("gcp", <CloudDatabase20Regular />, "Google Cloud", () =>
                grouped.gcp.length > 0 ? renderGcp() : <Hint value="gcp-empty">No Google Cloud snapshots added: browse them in the Google Cloud view (left rail)</Hint>)}
              {root("local", <Laptop20Regular />, "Local images", grouped.local, <HardDrive20Regular />)}
              {root("web", <Globe20Regular />, "Web URLs", grouped.web, <HardDrive20Regular />)}
              {root("unplaced", <QuestionCircle20Regular />, "Unplaced SAS URLs", grouped.unplaced, <HardDrive20Regular />)}
              {root("other", <Folder20Regular />, "Other disks", grouped.other, <HardDrive20Regular />)}
              {disks.length === 0 && (
                <TreeItem itemType="leaf" value="root-empty">
                  <TreeItemLayout iconBefore={<Add20Regular />} onClick={props.onAddDisk}>
                    <span className="tree-hint">Add a disk…</span>
                  </TreeItemLayout>
                </TreeItem>
              )}
            </>
          )}
        </Tree>
      </div>
      {dialog?.kind === "open" && (
        <OpenTargetDialog
          target={dialog.target}
          onClose={() => setDialog(null)}
          onStarted={(job) => {
            setDialog(null);
            props.onAzureJob(job);
            notify(`Opening ${dialog.target.label}; see Activities`, "info");
          }}
        />
      )}
      {dialog?.kind === "key" && (
        <StorageKeyDialog
          account={dialog.account}
          subscription={dialog.subscription}
          onClose={() => setDialog(null)}
          onTaken={() => {
            setDialog(null);
            setHeldKeys((s) => new Set([...s, lc(dialog.account)]));
            reloadAccount(dialog.subscription, dialog.account);
            notify(`Using the secondary key of ${dialog.account} for this session`, "success");
          }}
        />
      )}
      {dialog?.kind === "place" && (
        <PlaceDialog
          disk={dialog.disk}
          tenants={Array.isArray(tenants) ? tenants : null}
          onClose={() => setDialog(null)}
          onPlaced={() => {
            setDialog(null);
            notify(`Placed ${dialog.disk}`, "success");
            onDisksChanged();
          }}
        />
      )}
    </nav>
    </TreeMenuContext.Provider>
  );
}
