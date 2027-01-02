"""YARA rules over a volume's files, with YARA-X (VirusTotal's YARA engine, BSD-3-Clause; `pip install -e
".[yara]"` in the checkout).

Each selected file is read whole, as the file system gives it, and scanned once: a rule's condition can look anywhere
in it (`filesize`, `uint16(0)`, the pe and elf modules), so files are not cut into pieces. A file larger than the
size limit is not scanned, and is counted.

Rules come from files and folders given at the command line (`include` works there, relative to the including file)
or as rule text over the API, where `include` is refused: an API client never names a file on this computer for
cdexp to open. The external variables classic rule sets use are defined for every file: `filename`, `filepath`,
`extension` (lower case, without the dot) and `filetype` (empty: cdexp does not guess one for rules); bytes of a
name that are not UTF-8 are U+FFFD in them.
"""

from __future__ import annotations

import codecs
import json
import re
from pathlib import Path

MAX_RULES_TEXT = 16 << 20       # bytes of rule source, in all
MAX_RULE_FILES = 10_000
MAX_SHOWN = 32                  # bytes of each match shown
MAX_LISTED = 20                 # matches listed per rule and file (the count says how many there were)
MAX_MATCHES_PER_PATTERN = 1000
TIMEOUT = 60                    # seconds per file
SUFFIXES = (".yar", ".yara", ".rule", ".rules")
GLOBALS = {"filename": "", "filepath": "", "extension": "", "filetype": ""}


class RulesError(ValueError):
    pass


def engine():
    try:
        import yara_x
    except ImportError:
        raise RulesError('YARA scanning needs YARA-X: pip install -e ".[yara]" in the checkout (or yara-x)') from None
    return yara_x


_ESCAPED = re.compile(r"(?<!\\)(\\+)[\udc80-\udcff]")


def source(data: bytes, name: str = "the rules") -> str:
    """The text of a rules file. Windows editors put a byte order mark before it, or save UTF-16. In a file of an old character set, each byte that is not
    UTF-8 becomes \\xNN, which finds that same byte, as YARA itself does: replaced by U+FFFD, a string with such letters found nothing without a word."""
    for mark, codec in ((codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
        if data.startswith(mark):
            data = data[len(mark):]
            if codec != "utf-8":
                try:
                    return data.decode(codec)
                except UnicodeDecodeError as exc:       # replaced by U+FFFD, a string would look for that
                    raise RulesError(f"{name}: the UTF-16 is damaged at byte {len(mark) + exc.start}") from None
            break
    # after a backslash that escapes it, \\xNN would be the four characters: such a byte stays a fault, which the engine names
    return _ESCAPED.sub(lambda m: m[1] + "\ufffd" if len(m[1]) % 2 else m[0], data.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def rule_files(paths: list[str]) -> list[Path]:
    """The rule files the given paths name: a file as it is, a folder's .yar, .yara, .rule and .rules files
    (recursively, in name order). Each file once, however it is named: a folder and a file in it ("dir" and
    "dir/a.yar") gave the file twice, and yara-x refused its rules as duplicates (the engineering review's D-215)."""
    out: list[Path] = []
    seen: set = set()

    def add(found: Path) -> None:
        key = found.resolve()
        if key not in seen:
            seen.add(key)
            out.append(found)

    for given in paths:
        path = Path(given).expanduser()
        if path.is_dir():
            for found in sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in SUFFIXES):
                add(found)
        elif path.is_file():
            add(path)
        else:
            raise RulesError(f"{given}: no such file or folder")
        if len(out) > MAX_RULE_FILES:
            raise RulesError(f"more than {MAX_RULE_FILES} rule files")
    if not out:
        raise RulesError("no rule files (.yar, .yara, .rule or .rules) in " + ", ".join(paths))
    return out


def compile_rules(paths: list[str] | None = None, text: str | None = None):
    """(compiled rules, how many sources, warnings). Each rule file is its own namespace (its path), as yara's
    command line does with several files; rule text is the namespace "rules"."""
    yara_x = engine()
    compiler = yara_x.Compiler()
    for name, value in GLOBALS.items():
        compiler.define_global(name, value)
    sources = 0
    total = 0
    try:
        if text is not None:
            if len(text.encode("utf-8", "surrogatepass")) > MAX_RULES_TEXT:
                raise RulesError(f"the rules are more than {MAX_RULES_TEXT} bytes")
            compiler.enable_includes(False)
            compiler.new_namespace("rules")
            compiler.add_source(text, origin="rules")
            sources += 1
        for path in rule_files(paths) if paths else ():
            if total + path.stat().st_size > MAX_RULES_TEXT:      # before it is read whole (D-215)
                raise RulesError(f"the rules are more than {MAX_RULES_TEXT} bytes")
            data = path.read_bytes()
            total += len(data)
            if total > MAX_RULES_TEXT:
                raise RulesError(f"the rules are more than {MAX_RULES_TEXT} bytes")
            compiler.add_include_dir(str(path.parent))
            compiler.new_namespace(str(path))
            compiler.add_source(source(data, str(path)), origin=str(path))
            sources += 1
        rules = compiler.build()
    except yara_x.CompileError as exc:
        raise RulesError(f"the rules do not compile: {exc}") from None
    if not sources:
        raise RulesError("no rules: give rule files or folders (--rules)")
    warnings = [w.get("text") or str(w) if isinstance(w, dict) else str(w) for w in compiler.warnings()]
    return rules, sources, warnings


class Scanner:
    def __init__(self, rules, timeout: int = TIMEOUT):
        yara_x = engine()
        self.errors = (yara_x.ScanError, yara_x.TimeoutError)
        self.timeout_error = yara_x.TimeoutError
        self.scanner = yara_x.Scanner(rules)
        self.timeout = timeout
        self.scanner.set_timeout(timeout)
        self.scanner.max_matches_per_pattern(MAX_MATCHES_PER_PATTERN)
        self.scanner.console_log(lambda _message: None)          # the console module's output: not evidence

    def scan(self, data: bytes, path: str) -> list[dict]:
        """Each rule that matched: {rule, namespace, tags, meta, matches: [(pattern, offset, length, bytes)], count,
        capped (a string matched more often than is counted)}. Raises TimeoutError past the time limit."""
        # a name that is not UTF-8 (its bytes kept as surrogates) cannot be a rule's string: those bytes become U+FFFD
        path = path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        name = path.rsplit("/", 1)[-1]
        stem, dot, ext = name.rpartition(".")
        for key, value in (("filename", name), ("filepath", path), ("extension", ext.lower() if dot and stem else ""),
                           ("filetype", "")):
            self.scanner.set_global(key, value)
        try:
            results = self.scanner.scan(data)
        except self.timeout_error:
            raise TimeoutError from None
        out = []
        for rule in results.matching_rules:
            matches, count, capped = [], 0, False
            for pattern in rule.patterns:
                capped |= len(pattern.matches) >= MAX_MATCHES_PER_PATTERN
                for m in pattern.matches:
                    count += 1
                    if len(matches) < MAX_LISTED:
                        matches.append((pattern.identifier, m.offset, m.length,
                                        data[m.offset:m.offset + min(m.length, MAX_SHOWN)]))
            out.append({"rule": rule.identifier, "namespace": rule.namespace, "tags": list(rule.tags),
                        "meta": [(k, v.decode("utf-8", "backslashreplace") if isinstance(v, bytes) else v) for k, v in rule.metadata],
                        "matches": matches, "count": count, "capped": capped})
        return out


def shown(data: bytes) -> str:
    """A match's bytes as text: printable ASCII as it is, other bytes as \\xNN."""
    return "".join(chr(b) if 32 <= b < 127 and b != 0x5C else f"\\x{b:02x}" for b in data)


def matches_text(matches: list, count: int) -> str:
    text = "; ".join(f"{p}@{o}+{n} {shown(b)}" for p, o, n, b in matches)
    return text + (f"; ... {count - len(matches)} more" if count > len(matches) else "")


def matches_json(matches: list) -> str:
    return json.dumps([{"pattern": p, "offset": o, "length": n, "data": shown(b)} for p, o, n, b in matches],
                      ensure_ascii=False)
