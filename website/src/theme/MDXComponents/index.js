// The pages' tables: a wide one scrolls in a box of its own, which the keyboard reaches only while there is
// something to scroll to (WCAG 2.2, 2.1.1). The table itself stays a table for screen readers.
import React, { useEffect, useRef, useState } from "react";
import MDXComponents from "@theme-original/MDXComponents";
import Tabs from "@theme/Tabs";
import TabItem from "@theme/TabItem";

function ScrollTable(props) {
  const box = useRef(null);
  const [wide, setWide] = useState(false);
  useEffect(() => {
    const look = () => setWide(box.current !== null && box.current.scrollWidth > box.current.clientWidth);
    const watch = new ResizeObserver(look);
    watch.observe(box.current);
    look();
    return () => watch.disconnect();
  }, []);
  const reach = wide ? { tabIndex: 0, role: "group", "aria-label": "Table that scrolls sideways" } : {};
  return (
    <div className="table-scroll" ref={box} {...reach}>
      <table {...props} />
    </div>
  );
}

// The commands for macOS and Linux, and for Windows (src/page-layout.js); a choice holds for all pages
function SystemTabs({ children }) {
  const [unix, windows] = React.Children.toArray(children).filter(React.isValidElement);
  return (
    <Tabs groupId="system">
      <TabItem value="unix" label="macOS and Linux">{unix}</TabItem>
      <TabItem value="windows" label="Windows">{windows}</TabItem>
    </Tabs>
  );
}

export default { ...MDXComponents, table: ScrollTable, ostabs: SystemTabs };
