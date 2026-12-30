// The pages' tables: a wide one scrolls in a box of its own, which the keyboard reaches only while there is
// something to scroll to (WCAG 2.2, 2.1.1). The table itself stays a table for screen readers.
import React, { useEffect, useRef, useState } from "react";
import MDXComponents from "@theme-original/MDXComponents";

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

export default { ...MDXComponents, table: ScrollTable };
