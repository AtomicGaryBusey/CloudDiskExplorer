"""Tool output names no test case. The cdexp MCP server evaluates agents on public forensic cases (CFReDS and
others); a note or help text naming a case, a volume label or an answer gives the agent outside knowledge (round 21:
`lnk`'s note named a case's USB volume label). Docstrings and comments, which never reach output, may cite cases.
Every other string literal in cdexp is checked here."""

import ast
import pathlib
import re

import cdexp

CASES = re.compile(r"CFReDS|Data Leakage|Leakage PC|Authorized USB|secret_project|Schardt|Hacking Case|Mr\. Evil|"
                   r"IAMAN|HACKPLANET|LG Q7|OSDFCon|Africa DFIR|usb-0716|spy\.conspirator|Cruzer Fit|LMQ725|"
                   r"\bNIST\b|DFIR\.Science|M57|Digital Corpora", re.IGNORECASE)


def _strings(path: pathlib.Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = {id(node.body[0].value) for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body
            and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            yield node.lineno, node.value


def test_no_string_in_cdexp_names_a_test_case():
    root = pathlib.Path(cdexp.__file__).parent
    found = [f"{path.relative_to(root)}:{line}: {text[:120]!r}" for path in sorted(root.rglob("*.py"))
             for line, text in _strings(path) if CASES.search(text)]
    found += [f"{path.relative_to(root)}" for path in sorted(root.rglob("*")) if path.suffix in (".html", ".js", ".css")
              and CASES.search(path.read_text(encoding="utf-8", errors="replace"))]
    assert found == []


# Where a change came from (an evaluation round, the MCP server's report) is for comments: the examined agent reads
# the tool's output, and a round's name there is internal text it should not see (the MCP server's round r1220:
# fat-orphans' note said "the MCP server's round r1218: ... worked out by hand" in every Data Leakage run)
ROUNDS = re.compile(r"(?i)\bround r?\d|MCP server's|\beval(?:uation)? round|asked by the MCP")


def test_no_string_in_cdexp_names_an_evaluation_round():
    root = pathlib.Path(cdexp.__file__).parent
    found = [f"{path.relative_to(root)}:{line}: {text[:120]!r}" for path in sorted(root.rglob("*.py"))
             for line, text in _strings(path) if ROUNDS.search(text)]
    found += [f"{path.relative_to(root)}" for path in sorted(root.rglob("*")) if path.suffix in (".html", ".js", ".css")
              and ROUNDS.search(path.read_text(encoding="utf-8", errors="replace"))]
    assert found == []
