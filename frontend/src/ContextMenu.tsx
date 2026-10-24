import { Menu, MenuList, MenuPopover } from "@fluentui/react-components";
import { useEffect, useRef } from "react";
import type React from "react";

/** Where a right-click menu opens: the pointer, or (Shift+F10, the Menu key) under the element it was opened on. */
export interface MenuPoint {
  x: number;
  y: number;
}

/** The point for a contextmenu event. A keyboard one carries no pointer position (0, 0 in Chrome; no pointerType),
 *  so the menu goes under the element instead. The browser's own menu is suppressed. */
export function menuPoint(e: React.MouseEvent, element?: Element | null): MenuPoint {
  e.preventDefault();
  e.stopPropagation();
  const pointer = (e.nativeEvent as PointerEvent).pointerType;
  const fromKeyboard = (e.clientX === 0 && e.clientY === 0) || pointer === "";
  if (!fromKeyboard) return { x: e.clientX, y: e.clientY };
  const rect = (element ?? (e.currentTarget as Element)).getBoundingClientRect();
  return { x: rect.left + 16, y: rect.bottom };
}

/** The point under an element: for a menu opened from the keyboard. */
export function pointUnder(element: Element | null | undefined): MenuPoint | null {
  if (!element) return null;
  const rect = element.getBoundingClientRect();
  return { x: rect.left + 16, y: rect.bottom };
}

/** Shift+F10, the Windows key for the context menu: the browser makes no contextmenu event of it everywhere (not
 *  on macOS), so it is handled as a key. The Menu key does make one. */
export const isMenuShortcut = (e: React.KeyboardEvent) => e.key === "F10" && e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey;

/** A menu shown at `at` (right-click or keyboard), closed with Escape, a click elsewhere or a pick. */
export function ContextMenuAt({ at, onClose, label, children }: {
  at: MenuPoint | null;
  onClose: () => void;
  label: string;
  children: React.ReactNode;
}) {
  // Focus goes back where the menu was opened from when it closes (Escape, a pick): a menu at a point has no
  // trigger button for Fluent to return it to, and the keyboard user would be left on the page's body.
  // Taken while rendering the opening: by the time an effect of ours ran, the menu's own (a child's, run first)
  // would already have moved the focus into it.
  const opener = useRef<HTMLElement | null>(null);
  const restore = useRef<HTMLElement | null>(null);
  const wasOpen = useRef(false);
  if (at && !wasOpen.current) opener.current = document.activeElement as HTMLElement | null;
  wasOpen.current = !!at;
  // The focus is given back once the menu has left the page, not on a timer: Fluent's popover gives it back too as it
  // unmounts (to the page's body, a menu at a point having no trigger), and a timer could run before that and lose
  // (a full GUI sweep lost it every time after Add disk's dialogs). A frame later it is checked once more.
  useEffect(() => {
    const back = restore.current;
    if (at || !back) return;
    restore.current = null;
    if (!document.contains(back)) return;
    back.focus();
    const again = requestAnimationFrame(() => {
      if (document.activeElement === document.body && back.isConnected) back.focus();
    });
    return () => cancelAnimationFrame(again);
  }, [at]);
  const close = () => {
    restore.current = opener.current;
    onClose();
  };
  if (!at) return null;
  const target = {
    getBoundingClientRect: () =>
      ({ x: at.x, y: at.y, left: at.x, top: at.y, right: at.x, bottom: at.y, width: 0, height: 0, toJSON: () => ({}) }) as DOMRect,
  };
  return (
    <Menu open onOpenChange={(_, data) => !data.open && close()} positioning={{ target, position: "below", align: "start" }}>
      <MenuPopover>
        <MenuList aria-label={label}>{children}</MenuList>
      </MenuPopover>
    </Menu>
  );
}
