"""Move a group of analyses out of cdexp/ops.py into cdexp/analyses/MODULE.py, with no change of behaviour (the owner's
lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time).

    python tools/split_ops.py MODULE "docstring" run_a run_b ...

Moves each named top-level function, and every constant and private helper of ops that only the moving code uses
(found from the syntax tree, to a fixed point). The new module imports what the moved code still needs from ops;
relative imports inside it gain a level. ops re-exports, at its end, the run functions and every moved name anything
outside ops refers to as `ops.NAME` (cdexp, tests, tools). Refuses, changing nothing, when a test monkeypatches on ops
a name the moving code itself uses (the patch would no longer reach it) or when the module exists already.
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OPS = ROOT / "cdexp" / "ops.py"


def top_names(node) -> list[str]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, ast.Assign):
        return [t.id for t in node.targets if isinstance(t, ast.Name)]
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return [node.target.id]
    return []


def used_names(node) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


PATCHES = [re.compile(r"setattr\(\s*\w*ops\w*\s*,\s*[\"'](\w+)[\"']"),
           re.compile(r"setattr\(\s*[\"']cdexp\.ops\.(\w+)[\"']")]


def patched_names() -> set[str]:
    """Every name a test replaces on ops (monkeypatch.setattr(ops, "NAME"), an alias of ops, or "cdexp.ops.NAME")."""
    found = set()
    for path in (ROOT / "tests").rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in PATCHES:
            found |= set(pattern.findall(text))
    return found


def through_ops(path: Path) -> list[str]:
    """In a moved module, every name it takes from ops that a test patches there is looked up through ops at call
    time (`_ops.NAME`), as the code did in ops: imported by value, the patch would not reach it and the test would
    pass on the real function (a test that cannot fail). Returns the names rewritten."""
    import io
    import tokenize

    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text)
    patched = patched_names()
    imported = [a.name for node in tree.body if isinstance(node, ast.ImportFrom) and node.level == 2
                and node.module == "ops" for a in node.names]
    defined = {name for node in tree.body for name in top_names(node)}
    inside = {name for name in defined & patched
              if any(name in used_names(node) for node in tree.body if name not in top_names(node))}
    rewrite = sorted((set(imported) | inside) & patched)
    if not rewrite:
        return []
    if "from .. import ops as _ops" in text:
        text = text.replace("\n\nfrom .. import ops as _ops\n", "\n", 1)    # added once, below
    lines = text.split("\n")
    edits = []
    previous = None
    import_rows = {node.lineno for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == "ops"}
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.NAME and tok.string in rewrite and tok.start[0] not in import_rows \
                and not (previous is not None and previous.string in (".", "def", "class")):
            edits.append(tok.start)
        if tok.type not in (tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT):
            previous = tok
    for row, col in sorted(edits, reverse=True):
        line = lines[row - 1]
        lines[row - 1] = line[:col] + "_ops." + line[col:]
    text = "\n".join(lines)
    kept = [n for n in imported if n not in rewrite]
    text = re.sub(r"from \.\.ops import \(([^)]*)\)",
                  (f"from ..ops import ({', '.join(kept)})" if kept else "") , text, count=1)
    text = text.replace("from __future__ import annotations\n",
                        "from __future__ import annotations\n\nfrom .. import ops as _ops\n", 1)
    path.write_text(text, encoding="utf-8")
    return rewrite


def main(module: str, doc: str, runs: list[str]) -> None:
    target = ROOT / "cdexp" / "analyses" / f"{module}.py"
    if target.exists():
        sys.exit(f"{target} exists already")
    src = OPS.read_text(encoding="utf-8")
    tree = ast.parse(src)
    body = tree.body
    by_name = {name: node for node in body for name in top_names(node)}
    missing = [r for r in runs if r not in by_name]
    if missing:
        sys.exit(f"not in ops: {missing}")
    users: dict[str, set[str]] = {}          # name -> top-level names whose node uses it
    for node in body:
        for name in used_names(node):
            for owner in top_names(node) or ["<statement>"]:
                users.setdefault(name, set()).add(owner)
    moving = set(runs)
    held = patched_names()                   # a helper a test patches on ops stays there, called through ops
    for other in (ROOT / "cdexp" / "analyses").glob("*.py"):    # and one a module moved before takes from ops
        for node in ast.walk(ast.parse(other.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module == "ops" and node.level == 2:
                held |= {a.name for a in node.names}
    while True:                              # helpers and constants only the moving code uses
        grown = {name for name, owners in users.items()
                 if name in by_name and name not in moving and name not in held and owners <= moving
                 and (name.isupper() or name.startswith("_")) and len(top_names(by_name[name])) == 1}
        if not grown:
            break
        moving |= grown
    nodes = sorted({id(by_name[n]): by_name[n] for n in moving}.values(), key=lambda n: n.lineno)
    outside, patched = [], set()
    for path in list((ROOT / "cdexp").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")) + \
            list((ROOT / "tools").glob("*.py")):
        if path == OPS or path == target:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for name in moving:
            if re.search(rf"\bops\.{re.escape(name)}\b", text):
                outside.append(name)
            if re.search(rf"setattr\(\s*ops\s*,\s*[\"']{re.escape(name)}[\"']", text):
                patched.add(name)
    # a moving name a test patches on ops is re-exported there, and the moved code's own uses of it are looked up
    # through ops (through_ops), as they were: the patch reaches them
    exported = sorted(set(runs) | set(outside) | patched)
    needs = set()
    for node in nodes:
        needs |= used_names(node)
    module_names = set(by_name) | {(a.asname or a.name).split(".")[0] for node in body
                                   if isinstance(node, (ast.Import, ast.ImportFrom)) for a in node.names}
    needs = sorted((needs & module_names) - moving)
    lines = src.split("\n")
    spans = []
    for node in nodes:
        start = node.lineno - 1
        while start > 0 and lines[start - 1].startswith("#"):      # its comment above it goes with it
            start -= 1
        if getattr(node, "decorator_list", None):
            start = min(start, node.decorator_list[0].lineno - 1)
        spans.append((start, node.end_lineno))
    blocks = ["\n".join(lines[a:b]) for a, b in spans]
    text = "\n\n\n".join(blocks)
    text = re.sub(r"^(\s*)from \. import ", r"\1from .. import ", text, flags=re.M)
    text = re.sub(r"^(\s*)from \.(\w)", r"\1from ..\2", text, flags=re.M)
    imports, from_ops = [], []
    import_nodes = [n for n in body if isinstance(n, (ast.Import, ast.ImportFrom))]
    for name in needs:
        node = by_name.get(name)
        moved_before = any(isinstance(imp, ast.ImportFrom) and (imp.module or "").startswith("analyses.")
                           and any((al.asname or al.name) == name for al in imp.names) for imp in import_nodes)
        if node is not None or moved_before:     # one moved before is taken through ops, where tests patch it
            from_ops.append(name)
            continue
        for imp in import_nodes:
            for alias in imp.names:
                if (alias.asname or alias.name).split(".")[0] == name:
                    if isinstance(imp, ast.ImportFrom):
                        source = ("." * (imp.level + 1 if imp.level else 0)) + (imp.module or "")
                        imports.append(f"from {source} import {alias.name}"
                                       + (f" as {alias.asname}" if alias.asname else ""))
                    else:
                        imports.append(f"import {alias.name}" + (f" as {alias.asname}" if alias.asname else ""))
    head = [f'"""{doc}"""', "", "from __future__ import annotations", ""] + sorted(set(imports))
    if from_ops:
        head.append(f"from ..ops import ({', '.join(from_ops)})")
    target.write_text("\n".join(head) + "\n\n\n" + text.rstrip("\n") + "\n", encoding="utf-8")
    for a, b in reversed(spans):
        del lines[a:b]
    out = re.sub(r"\n{4,}", "\n\n\n", "\n".join(lines)).rstrip("\n")
    out += (f"\nfrom .analyses.{module} import ({', '.join(exported)})  # noqa: E402,F401\n")
    OPS.write_text(out, encoding="utf-8")
    print(f"moved {len(moving)} names to cdexp/analyses/{module}.py: {', '.join(sorted(moving))}")
    print(f"ops re-exports: {', '.join(exported)}")
    print(f"from ops: {', '.join(from_ops) or '-'}; imports: {'; '.join(sorted(set(imports))) or '-'}")
    rewritten = through_ops(target)
    if rewritten:
        print(f"looked up through ops (tests patch them there): {', '.join(rewritten)}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--through-ops"]:          # the pass alone, over every moved module
        for moved in sorted((ROOT / "cdexp" / "analyses").glob("*.py")):
            if moved.name != "__init__.py":
                print(moved.name, through_ops(moved))
        sys.exit(0)
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
