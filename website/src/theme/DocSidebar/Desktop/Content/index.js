import React from "react";
import clsx from "clsx";
import SidebarMenu from "@site/src/components/SidebarMenu";

export default function DocSidebarDesktopContent({ path, sidebar, className }) {
  return (
    <nav aria-label="Pages" className={clsx("menu thin-scrollbar page-menu", className)}>
      <SidebarMenu id="menu" sidebar={sidebar} path={path} />
    </nav>
  );
}
