import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useId } from "react";
import type React from "react";
import {
  ArrowSortDown16Regular,
  ArrowSortUp16Regular,
  Delete16Regular,
  Document20Regular,
  DocumentDismiss20Regular,
  Folder20Filled,
  FolderProhibited20Regular,
  Link20Regular,
  Warning16Filled,
} from "@fluentui/react-icons";
import { entryKey, type Entry } from "./api";
import { isMenuShortcut, menuPoint, pointUnder, type MenuPoint } from "./ContextMenu";
import { ambiguousName, displayName, formatBytes, formatTime, kindLabel, listedTime, printable, streamNoun } from "./format";
import { PathText } from "./PathText";

export type SortColumn = "name" | "size" | "mtime" | "btime" | "kind" | "deleted" | "path";
export interface SortState {
  column: SortColumn;
  direction: "asc" | "desc";
}

interface Column {
  id: SortColumn;
  label: string;
  width: number;
  right?: boolean;
  render: (e: Entry) => React.ReactNode;
  title?: string;
}

const ROW = 28;
const OVERSCAN = 12;

function EntryIcon({ entry }: { entry: Entry }) {
  if (entry.kind === "dir" && !entry.stream)
    return entry.deleted ? (
      <FolderProhibited20Regular className="icon-folder" />
    ) : (
      <Folder20Filled className="icon-folder" />
    );
  if (entry.kind === "symlink") return <Link20Regular className="icon-file" />;
  return entry.deleted ? <DocumentDismiss20Regular className="icon-file" /> : <Document20Regular className="icon-file" />;
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function sortEntries(rows: Entry[], sort: SortState): Entry[] {
  const dir = sort.direction === "asc" ? 1 : -1;
  const value = (e: Entry): string | number => {
    switch (sort.column) {
      case "size":
        return e.size ?? -1;
      case "mtime":
        return listedTime(e, "mtime").iso ?? "";
      case "btime":
        return listedTime(e, "btime").iso ?? "";
      case "kind":
        return kindLabel(e);
      case "deleted":
        return e.deleted ? 1 : 0;
      case "path":
        return e.path;
      default:
        return e.name;
    }
  };
  return [...rows].sort((a, b) => {
    // Folders first, like a file manager, whatever the sort column.
    if ((a.kind === "dir") !== (b.kind === "dir")) return a.kind === "dir" ? -1 : 1;
    const va = value(a);
    const vb = value(b);
    let c = typeof va === "number" && typeof vb === "number" ? va - vb : collator.compare(String(va), String(vb));
    if (c === 0) c = collator.compare(a.name, b.name);
    return c * dir;
  });
}

type Clock = "UTC" | "local" | "mixed";

/** Which clock a listing's times are on: FAT's are the writer's, as are those of exFAT entries with no offset. */
function clockOf(rows: Entry[], which: "mtime" | "btime"): Clock {
  let utc = false;
  let local = false;
  for (const e of rows) {
    if (!e[which]) continue;
    if (listedTime(e, which).utc) utc = true;
    else local = true;
    if (utc && local) return "mixed";
  }
  return local ? "local" : "UTC";
}

function timeColumn(id: "mtime" | "btime", name: string, clock: Clock): Column {
  return {
    id,
    label: clock === "mixed" ? `${name} (UTC or local)` : `${name} (${clock})`,
    // whole under wider text spacing too (WCAG 1.4.12): a cut date reads as another one
    width: clock === "mixed" ? 232 : 184,
    render: (e) => {
      const { iso, utc } = listedTime(e, id);
      if (!iso || utc) return formatTime(iso);
      return (
        <span title="The writer's local time: no zone recorded, so UTC is unknown until a zone is set">
          {formatTime(iso)}{clock === "mixed" ? " local" : ""}
        </span>
      );
    },
  };
}

interface Props {
  rows: Entry[];
  sort: SortState;
  onSort: (sort: SortState) => void;
  selected: Set<string>;
  onSelect: (keys: Set<string>, focused: Entry | null) => void;
  onOpen: (entry: Entry) => void;
  onUp?: () => void;
  showPath?: boolean;
  emptyText: string;
  label: string;
  /** A right-click (or Shift+F10, the Menu key) on rows: the entries it applies to and where to show the menu. */
  onContextMenu?: (entries: Entry[], at: MenuPoint) => void;
  /** The volume's file system: names the streams in a tooltip. */
  fsType?: string | null;
}

const clampIndex = (index: number, length: number) => Math.max(0, Math.min(length - 1, index));

export function FileGrid({ rows, sort, onSort, selected, onSelect, onOpen, onUp, showPath, emptyText, label, onContextMenu, fsType }: Props) {
  const scroller = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(400);
  const [focus, setFocus] = useState(0);
  const anchor = useRef(0);
  const current = useRef<string | null>(null);   // the focused row's key: it stays the current one when rows move
  const sorted = useRef(sort);
  const [widths, setWidths] = useState<Record<string, number>>({});

  const clocks = useMemo(() => ({ mtime: clockOf(rows, "mtime"), btime: clockOf(rows, "btime") }), [rows]);
  const columns: Column[] = useMemo(() => {
    const cols: Column[] = [
      {
        id: "name",
        label: "Name",
        width: 340,
        render: (e) => (
          <>
            <EntryIcon entry={e} />
            <span
              className="name-text"
              title={[
                displayName(e.name) + (e.stream ? `:${printable(e.stream)} (${streamNoun(fsType, false)})` : ""),
                e.deleted ? "deleted; recovered from filesystem metadata" : "",
                ambiguousName(e.name) ? "the name ends with a dot or space, which Windows tools strip" : "",
                e.known_bad ? `matched a known-bad hash set: ${printable(e.known_bad)}` : "",
              ].filter(Boolean).join("\n")}
            >
              <bdi dir="ltr">{displayName(e.name)}</bdi>
              {e.stream && <span className="stream-suffix">:{printable(e.stream)}</span>}
            </span>
            {e.known_bad && (
              <span className="known-bad-flag" role="img" aria-label="matched a known-bad hash set"
                    title={`matched a known-bad hash set: ${printable(e.known_bad)}`}>
                <Warning16Filled /> known-bad
              </span>
            )}
            {e.cut_short && !e.stream && (
              <span className="deleted-flag" title={`not the whole file: ${printable(e.cut_short)}`}>
                <Warning16Filled /> cut short
              </span>
            )}
          </>
        ),
      },
    ];
    if (showPath)
      cols.push({ id: "path", label: "Path", width: 380, render: (e) => <span title={printable(e.path)}><PathText path={printable(e.path)} /></span> });
    cols.push(
      {
        id: "size",
        label: "Size",
        width: 96,
        right: true,
        render: (e) => (e.stream ? formatBytes(e.streams[e.stream] ?? null) : e.kind === "dir" ? "" : formatBytes(e.size)),
      },
      timeColumn("mtime", "Modified", clocks.mtime),
      timeColumn("btime", "Created", clocks.btime),
      { id: "kind", label: "Kind", width: 120, render: (e) => kindLabel(e) },
      {
        id: "deleted",
        label: "Deleted",
        width: 100,
        render: (e) =>
          e.deleted ? (
            <span className="deleted-flag">
              <Delete16Regular /> Deleted
            </span>
          ) : (
            ""
          ),
      },
    );
    return cols.map((c) => ({ ...c, width: widths[c.id] ?? c.width }));
  }, [showPath, widths, fsType, clocks.mtime, clocks.btime]); // fsType: the stream noun changes once an unlock shows the file system (D-821)

  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setHeight(el.clientHeight));
    observer.observe(el);
    setHeight(el.clientHeight);
    return () => observer.disconnect();
  }, []);

  // New listing: back to the top.
  useEffect(() => {
    setFocus(0);
    current.current = null;
    anchor.current = 0;
    if (scroller.current) scroller.current.scrollTop = 0;
  }, [rows.length === 0 ? "" : rows[0]?.parent_path, showPath]); // eslint-disable-line react-hooks/exhaustive-deps

  const first = Math.max(0, Math.floor(scrollTop / ROW) - OVERSCAN);
  const last = Math.min(rows.length, Math.ceil((scrollTop + height) / ROW) + OVERSCAN);

  const scrollIntoView = useCallback(
    (index: number) => {
      const el = scroller.current;
      if (!el) return;
      const top = index * ROW;
      const header = 30;
      if (top < el.scrollTop) el.scrollTop = top;
      else if (top + ROW > el.scrollTop + el.clientHeight - header) el.scrollTop = top + ROW - el.clientHeight + header;
    },
    [],
  );

  // Sorted, filtered or loaded further, the rows move: the current row follows its entry. Left at its place in the list
  // it named another file than the selected one, and Enter opened that.
  useLayoutEffect(() => {
    const resorted = sorted.current !== sort;
    sorted.current = sort;
    if (current.current === null) return;
    const index = rows.findIndex((r) => entryKey(r) === current.current);
    if (index < 0) current.current = null;
    setFocus(Math.max(0, index));
    anchor.current = Math.max(0, index);
    if (resorted && index >= 0) scrollIntoView(index);
  }, [rows, sort, scrollIntoView]);

  const moveTo = useCallback(
    (index: number) => {
      setFocus(index);
      current.current = entryKey(rows[index]);
      scrollIntoView(index);
    },
    [rows, scrollIntoView],
  );

  const selectIndex = useCallback(
    (index: number, mode: "single" | "toggle" | "range") => {
      if (!rows.length) return;
      index = clampIndex(index, rows.length);
      let keys: Set<string>;
      if (mode === "range") {
        const [a, b] = [Math.min(anchor.current, index), Math.max(anchor.current, index)];
        keys = new Set(rows.slice(a, b + 1).map(entryKey));
      } else if (mode === "toggle") {
        keys = new Set(selected);
        const key = entryKey(rows[index]);
        if (keys.has(key)) keys.delete(key);
        else keys.add(key);
        anchor.current = index;
      } else {
        keys = new Set([entryKey(rows[index])]);
        anchor.current = index;
      }
      moveTo(index);
      onSelect(keys, rows[index]);
    },
    [rows, selected, onSelect, moveTo],
  );

  // The menu acts on the selection when the row is part of it, else on that row alone (selected first, as file
  // managers do).
  const contextAt = (index: number, at: MenuPoint) => {
    if (!onContextMenu || !rows[index]) return;
    const key = entryKey(rows[index]);
    if (selected.has(key)) {
      onContextMenu(rows.filter((r) => selected.has(entryKey(r))), at);
    } else {
      selectIndex(index, "single");
      onContextMenu([rows[index]], at);
    }
  };

  const onKeyDown = (ev: React.KeyboardEvent) => {
    if (ev.target !== ev.currentTarget) return;   // a column's button: its Enter sorts, and does not open a file
    if (isMenuShortcut(ev) && onContextMenu && rows.length) {
      ev.preventDefault();
      const row = scroller.current?.querySelector(`[aria-rowindex="${focus + 2}"]`);
      const at = pointUnder(row);
      if (at) contextAt(focus, at);
      return;
    }
    const page = Math.max(1, Math.floor(height / ROW) - 1);
    const mode = ev.shiftKey ? "range" : "single";
    const moves: Record<string, number> = {
      ArrowDown: focus + 1,
      ArrowUp: focus - 1,
      PageDown: focus + page,
      PageUp: focus - page,
      Home: 0,
      End: rows.length - 1,
    };
    if (ev.key in moves) {
      ev.preventDefault();
      // with Ctrl or Cmd only the current row moves, and Space adds or removes it: separate files without a mouse
      if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && rows.length) moveTo(clampIndex(moves[ev.key], rows.length));
      else selectIndex(moves[ev.key], mode);
    } else if (ev.key === " " && rows[focus]) {
      ev.preventDefault();
      selectIndex(focus, "toggle");
    } else if (ev.key === "Enter" && rows[focus]) {
      ev.preventDefault();
      onOpen(rows[focus]);
    } else if (ev.key === "Backspace" && onUp) {
      ev.preventDefault();
      onUp();
    } else if ((ev.key === "a" || ev.key === "A") && (ev.metaKey || ev.ctrlKey)) {
      ev.preventDefault();
      onSelect(new Set(rows.map(entryKey)), rows[focus] ?? null);
    } else if (ev.key === "Escape") {
      onSelect(new Set(), null);
    }
  };

  const resizeBy = (column: Column, by: number) =>
    setWidths((w) => ({ ...w, [column.id]: Math.max(60, column.width + by) }));

  const startResize = (ev: React.MouseEvent, column: Column) => {
    ev.preventDefault();
    ev.stopPropagation();
    const startX = ev.clientX;
    const startWidth = column.width;
    const move = (e: MouseEvent) =>
      setWidths((w) => ({ ...w, [column.id]: Math.max(60, startWidth + e.clientX - startX) }));
    const up = () => {
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };

  const gridId = useId();   // names each row, for the grid's aria-activedescendant: the row a screen reader speaks
  const totalWidth = columns.reduce((sum, c) => sum + c.width, 0);

  return (
    <div
      ref={scroller}
      className="grid"
      role="grid"
      aria-label={label}
      aria-rowcount={rows.length + 1}
      aria-multiselectable
      aria-activedescendant={focus >= first && focus < Math.min(last, rows.length) ? `${gridId}-${focus}` : undefined}
      tabIndex={0}
      onScroll={(e) => setScrollTop((e.target as HTMLDivElement).scrollTop)}
      onKeyDown={onKeyDown}
      onContextMenu={(e) => {
        // Reaches here from the Menu key (the grid has the focus; Chrome gives the grid's centre as the point) or a
        // click below the last row: the focused row, its menu under it.
        if (!onContextMenu || !rows.length) return;
        e.preventDefault();
        e.stopPropagation();   // or the menu opened here sees the same event as a click outside it, and closes
        const row = scroller.current?.querySelector(`[aria-rowindex="${focus + 2}"]`);
        contextAt(focus, pointUnder(row) ?? menuPoint(e));
      }}
    >
      <div className="grid-header" role="row" aria-rowindex={1} style={{ width: totalWidth }}>
        {columns.map((c) => {
          const active = sort.column === c.id;
          return (
            <div
              key={c.id}
              role="columnheader"
              aria-sort={active ? (sort.direction === "asc" ? "ascending" : "descending") : "none"}
              className="grid-hwrap"
              style={{ width: c.width }}
            >
              <button
                className={`grid-hcell${c.right ? " right" : ""}`}
                aria-keyshortcuts="Shift+ArrowLeft Shift+ArrowRight"
                onClick={() =>
                  onSort({ column: c.id, direction: active && sort.direction === "asc" ? "desc" : "asc" })
                }
                onKeyDown={(e) => {
                  if (!e.shiftKey || (e.key !== "ArrowLeft" && e.key !== "ArrowRight")) return;
                  e.preventDefault();
                  resizeBy(c, e.key === "ArrowRight" ? 16 : -16);   // what dragging the column's edge does
                }}
              >
                {c.label}
                {active && (sort.direction === "asc" ? <ArrowSortUp16Regular /> : <ArrowSortDown16Regular />)}
              </button>
              <span className="col-resizer" onMouseDown={(e) => startResize(e, c)} />
            </div>
          );
        })}
      </div>
      {rows.length === 0 ? (
        <div className="grid-empty">{emptyText}</div>
      ) : (
        <div style={{ height: rows.length * ROW, position: "relative", width: totalWidth }}>
          {rows.slice(first, last).map((entry, i) => {
            const index = first + i;
            const key = entryKey(entry);
            const isSelected = selected.has(key);
            return (
              <div
                key={key}
                id={`${gridId}-${index}`}
                role="row"
                aria-rowindex={index + 2}
                aria-selected={isSelected}
                className={`grid-row${isSelected ? " selected" : ""}${index === focus ? " focused" : ""}${
                  entry.deleted ? " deleted" : ""
                }`}
                style={{ position: "absolute", top: index * ROW, left: 0, width: totalWidth }}
                onMouseDown={(e) => {
                  if (e.button !== 0) return;
                  selectIndex(index, e.shiftKey ? "range" : e.metaKey || e.ctrlKey ? "toggle" : "single");
                }}
                onDoubleClick={() => onOpen(entry)}
                onContextMenu={(e) => contextAt(index, menuPoint(e))}
              >
                {columns.map((c) => (
                  <div
                    key={c.id}
                    role="gridcell"
                    className={`grid-cell${c.right ? " right" : ""}`}
                    style={{ width: c.width }}
                  >
                    {c.render(entry)}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
