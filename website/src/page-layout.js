// The layout that the pages' Markdown does not say itself:
// - on an endpoint's page, the requests and the responses are in a column beside the text that they belong to;
// - commands for macOS and Linux, and then for Windows, are two tabs.
const METHOD = /\b(GET|POST|DELETE)\b/;
const el = (tagName, properties, children) => ({ type: "element", tagName, properties, children });
const text = (node) => (node.type === "text" ? node.value : (node.children ?? []).map(text).join(""));
const is = (node, ...names) => node?.type === "element" && names.includes(node.tagName);
const blank = (node) => node.type === "text" && !node.value.trim();

function titled(pre, title) {
  const code = pre.children.find((c) => is(c, "code"));
  if (code) code.properties = { ...code.properties, metastring: `title="${title}"` };
  return pre;
}

function request(heading) {
  const lines = text(heading).replace(/(?:;|,| and) (?=(?:GET|POST|DELETE) )/g, "\n").split("\n");
  const token = lines.length === 1 ? "\nX-Cdexp-Token: TOKEN" : "";
  const code = el("code", { className: ["language-http"] }, [{ type: "text", value: `${lines.join("\n")}${token}\n` }]);
  return titled(el("pre", {}, [code]), lines.length === 1 ? "Request" : "Requests");
}

function tagged(heading) {
  heading.children = heading.children.flatMap((c) =>
    c.type !== "text" ? [c] : c.value.split(/\b(GET|POST|DELETE)\b/).filter(Boolean).map((part) =>
      METHOD.test(part) ? el("span", { className: ["method", `method--${part.toLowerCase()}`] }, [{ type: "text", value: part }])
        : { type: "text", value: part }));
}

function beside(tree) {
  const rows = [];
  let row, full; // full: the next words go below the code
  const next = () => { rows.push((row = { words: [], code: [] })); full = false; };
  next();
  for (const node of tree.children.filter((n) => !blank(n))) {
    if (is(node, "pre")) {
      const label = row.words.at(-1);
      const said = is(label, "p") && /^((?:Request|Response)(?: body)?(?: \d{3})?):$/.exec(text(label).trim());
      if (said) { row.words.pop(); titled(node, said[1]); }
      row.code.push(node);
      full = full || !said; // code with a title of its own can be beside words that come after it
      continue;
    }
    if (full || (row.code.length && is(node, "h3", "h4"))) next();
    if (is(node, "h2") && METHOD.test(text(node))) {
      row.code.push(request(node));
      tagged(node);
    }
    row.words.push(node);
  }
  tree.children = rows.map(({ words, code }) => el("div", { className: ["api-row"] }, [
    el("div", { className: ["api-words"] }, words),
    ...(code.length ? [el("div", { className: ["api-code"] }, [el("div", {}, code)])] : []),
  ]));
}

function systems(tree) {
  const nodes = tree.children.filter((n) => !blank(n));
  for (let n = 0; n + 3 < nodes.length; n++) {
    const [unix, one, windows, two] = nodes.slice(n, n + 4);
    if (is(unix, "p") && is(one, "pre") && is(windows, "p") && is(two, "pre")
        && /^On macOS and Linux\b.*:$/s.test(text(unix)) && /^On Windows\b.*:$/s.test(text(windows))) {
      nodes.splice(n, 4, el("ostabs", {}, [el("div", {}, [unix, one]), el("div", {}, [windows, two])]));
    }
  }
  tree.children = nodes;
}

module.exports = () => (tree, file) => {
  if (/reference\/gui-api\/[^/]+\/[^/]+$/.test(String(file.path).replaceAll("\\", "/"))) beside(tree);
  else systems(tree);
};
