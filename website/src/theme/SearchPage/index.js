// The search page of @easyops-cn/docusaurus-search-local, with a main region, and with the number of results said by
// a screen reader when it changes (WCAG 2.2, 1.3.1 and 4.1.3): the page itself changes it silently.
import React, { useEffect, useState } from "react";
import SearchPage from "@theme-original/SearchPage";

export default function AnnouncedSearchPage(props) {
  const [count, setCount] = useState("");
  useEffect(() => {
    const page = document.getElementById("__docusaurus_skipToContent_fallback");
    if (!page) return undefined;
    page.setAttribute("role", "main");
    let wait;
    const look = () => {
      clearTimeout(wait); // not at each letter typed
      wait = setTimeout(() => setCount(page.querySelector(".container > p")?.textContent ?? ""), 700);
    };
    const watch = new MutationObserver(look);
    watch.observe(page, { childList: true, subtree: true, characterData: true });
    look();
    return () => {
      watch.disconnect();
      clearTimeout(wait);
      page.removeAttribute("role");
    };
  }, []);
  return (
    <>
      <SearchPage {...props} />
      <div role="status" className="only-for-screen-readers">{count}</div>
    </>
  );
}
