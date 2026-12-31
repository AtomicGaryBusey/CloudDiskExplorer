"""Reproducibility check: the same build, the same images, the same output on every platform (standards item 8).

ISO/IEC 27042 3.17 and 3.18 define repeatability (the same result from the same method, environment and examiner)
and reproducibility (from the same method elsewhere). PROBES runs fixed cdexp commands on images committed under
tests/fixtures, each in a fresh process with its own configuration and cache folders. Each probe's stdout,
stderr, exit status and every file it writes are hashed. `cdexp reproduce --output FILE` writes those hashes, with
the build and the platform; `cdexp reproduce --compare A B ...` compares runs and names each difference. A
difference listed in EXPECTED is said to be expected, with the reason. Any other difference fails the comparison.

The work folder's own path is replaced by WORK in stdout and stderr before they are hashed, because each run has
its own folder. Nothing else is normalized: a path separator, a line ending, a time in the machine's zone or a
sort order that differs is a real difference.
"""

from __future__ import annotations

import difflib
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import build
from .winpath import remove_tree

TEXT_CAP = 256 << 10        # the stdout and stderr kept for a diff (the hash is of the whole)


@dataclass(frozen=True)
class Probe:
    id: str
    args: tuple[str, ...]           # cdexp's arguments; images by their name in the work folder
    note: str = ""


# The images: name in the work folder -> how to make it from tests/fixtures
IMAGES = {
    "ntfs.img": ("gunzip", "ntfs-meta.img.gz"),
    "multi.img": ("gunzip", "multi-fs.img.gz"),
    "windel-FAT.vhd": ("untar", "fat-deleted-windows.tar.xz"),
    "winorph.vhd": ("untar", "fat-deleted-windows.tar.xz"),
    "encase6-best.E01": ("copy", "ewf/encase6-best.E01"),
}

PROBES: list[Probe] = [
    Probe("ntfs-info", ("info", "ntfs.img")),
    Probe("ntfs-ls-utc", ("ls", "-l", "--times", "utc", "ntfs.img", "/")),
    Probe("ntfs-ls-default", ("ls", "-l", "ntfs.img", "/"), "times in the default form"),
    Probe("ntfs-find", ("find", "ntfs.img", "*")),
    Probe("ntfs-stat", ("stat", "ntfs.img", "/ea.txt")),
    Probe("ntfs-cat", ("cat", "ntfs.img", "/owned.txt")),
    Probe("ntfs-timeline", ("timeline", "ntfs.img", "-o", "out/ntfs.body")),
    Probe("ntfs-cp", ("cp", "ntfs.img", "/", "-r", "-o", "out/ntfs-export")),
    Probe("ntfs-grep", ("grep", "ntfs.img", "--text", "owned", "-i")),
    Probe("ext-find", ("find", "-v", "0", "multi.img", "*")),
    Probe("xfs-find", ("find", "-v", "1", "multi.img", "*")),
    Probe("multi-ntfs-find", ("find", "-v", "2", "multi.img", "*")),
    Probe("xfs-timeline", ("timeline", "-v", "1", "multi.img", "-o", "out/xfs.body")),
    Probe("ext-cp", ("cp", "-v", "0", "multi.img", "/dir1", "-r", "-o", "out/ext-export")),
    Probe("fat-deleted", ("find", "--deleted-only", "windel-FAT.vhd", "*")),
    Probe("fat-stat", ("stat", "windel-FAT.vhd", "/A long deleted name.txt")),
    Probe("fat-orphans", ("fat-orphans", "--format", "json", "winorph.vhd")),
    Probe("ewf-info", ("info", "encase6-best.E01")),
    Probe("ewf-check", ("check-image", "encase6-best.E01")),
    # analyses and volume metadata (2026-12-03): the outputs an examiner reports from, JSON where the command has it
    Probe("ntfs-volinfo", ("volinfo", "ntfs.img")),
    Probe("ntfs-check-volume", ("check-volume", "ntfs.img")),
    Probe("ntfs-check-times", ("check-times", "ntfs.img")),
    Probe("ntfs-nonzero-map", ("nonzero-map", "--format", "json", "ntfs.img")),
    Probe("ext-volinfo", ("volinfo", "-v", "0", "multi.img")),
    Probe("ext-deleted", ("ext-deleted", "--format", "json", "-v", "0", "multi.img")),
    Probe("ext-journal", ("ext-journal", "--format", "json", "-v", "0", "multi.img")),
    Probe("xfs-deleted", ("xfs-deleted", "--format", "json", "-v", "1", "multi.img")),
    Probe("xfs-log", ("xfs-log", "--format", "json", "-v", "1", "multi.img")),
    Probe("fat-check-volume", ("check-volume", "windel-FAT.vhd")),
]

# Differences known to be legitimate: (probe id, part) -> why. A part is "stdout", "stderr", "exit" or a file's path.
EXPECTED: dict[tuple[str, str], str] = {}

# Fields that record the run, not the evidence: masked before two files of these kinds are compared, so a
# difference only there is expected, and any other difference in the same file still shows.
MASKS = {
    ".provenance.json": "its written_at (when the file was written), source_reads (how the run's reads went) and build.libraries (the libraries installed, "
                        "compared run against run)",
    "cdexp-manifest.csv": "its extracted_at (when each file was copied) and the separators of its output column "
                          "(the local path, in the examining machine's form)",
}


def _masked(path: str, text: str) -> str | None:
    """The file's text with the run's own fields masked, or None where none apply or it cannot be read."""
    import csv
    import io

    try:
        if path.endswith(".provenance.json"):
            data = json.loads(text)
            data["written_at"] = "TIME"
            data.pop("source_reads", None)
            if isinstance(data.get("build"), dict):
                data["build"]["libraries"] = "LIBRARIES"
            return json.dumps(data, sort_keys=True, indent=1)
        if path.endswith("cdexp-manifest.csv"):
            rows = list(csv.reader(io.StringIO(text, newline="")))
            header = rows[0]
            at, output = header.index("extracted_at"), header.index("output")
            for row in rows[1:]:
                if len(row) == len(header):
                    row[at] = "TIME"
                    row[output] = row[output].replace("\\", "/")
            out = io.StringIO()
            csv.writer(out, lineterminator="\n").writerows(rows)
            return out.getvalue()
    except (ValueError, KeyError, IndexError):
        return None
    return None


_ELAPSED = re.compile(r"\bin \d+(?:\.\d+)?s\b")
_LOCAL_PATH = re.compile(r"(manifest: )(\S+)")
STREAM_MASK = ("the elapsed time a command reports (\"in 0.1s\") and the separators of the local path it wrote "
               "its manifest to (\"manifest: out\\x\\cdexp-manifest.csv\" on Windows)")


def _masked_stream(text: str) -> str:
    text = _ELAPSED.sub("in Ts", text)
    return _LOCAL_PATH.sub(lambda m: m.group(1) + m.group(2).replace("\\", "/"), text)


def _mask_reason(path: str) -> str:
    return next(reason for suffix, reason in MASKS.items() if path.endswith(suffix))


def _fixtures(folder: Path | None = None) -> Path:
    if folder is None:
        folder = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
        if not folder.is_dir():
            raise SystemExit("reproduce needs the test images: run it from a source checkout, or give --fixtures "
                             "with a copy of the checkout's tests/fixtures")
    missing = [source for _, source in IMAGES.values() if not (Path(folder) / source).is_file()]
    if missing:
        raise SystemExit(f"{folder} lacks {', '.join(sorted(set(missing)))}")
    return Path(folder)


def _make_images(work: Path, fixtures: Path | None = None) -> dict[str, str]:
    fixtures = _fixtures(fixtures)
    made = {}
    for name, (how, source) in IMAGES.items():
        target = work / name
        if how == "gunzip":
            with gzip.open(fixtures / source) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        elif how == "untar":
            with tarfile.open(fixtures / source) as tar:
                member = tar.getmember(name)
                with tar.extractfile(member) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
        else:
            shutil.copyfile(fixtures / source, target)
        made[name] = _sha256_file(target)
    return made


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _normalize(data: bytes, work: Path) -> bytes:
    for form in {str(work), str(work.resolve()), str(work).replace("\\", "/"), str(work.resolve()).replace("\\", "/")}:
        data = data.replace(form.encode("utf-8"), b"WORK")
    return data


def _text(data: bytes) -> str:
    return data[:TEXT_CAP].decode("utf-8", "backslashreplace")


def _utc_offset(at: float | None = None) -> int:
    """This machine's offset from UTC, in seconds east, at that moment (now). Not `time.altzone`, which is summer time's all
    year round where the zone has one."""
    return time.localtime(at).tm_gmtoff


def _platform() -> dict:
    return {"system": platform.platform(), "machine": platform.machine(), "python": platform.python_version(),
            "implementation": platform.python_implementation(), "zone": time.tzname, "tz_env": os.environ.get("TZ"),
            "utc_offset_seconds": _utc_offset(),
            "filesystem_encoding": sys.getfilesystemencoding(), "stdout_encoding_env": os.environ.get(
                "PYTHONIOENCODING")}


def run(temp: Path | None = None, only: list[str] | None = None, log=print, fixtures: Path | None = None) -> dict:
    """Run the probes in a fresh work folder and return their hashes."""
    probes = [p for p in PROBES if not only or p.id in only]
    unknown = set(only or ()) - {p.id for p in PROBES}
    if unknown:
        raise SystemExit(f"unknown probe(s) {', '.join(sorted(unknown))}")
    work = Path(tempfile.mkdtemp(prefix="cdexp-reproduce-", dir=temp))
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        images = _make_images(work, fixtures)
        results = []
        for probe in probes:
            out = work / "out"
            if out.exists():
                remove_tree(out)
            out.mkdir()
            home = work / "state" / probe.id      # each probe starts with no saved sources and no cache
            env = {**os.environ, "CDEXP_CONFIG": str(home / "config"), "CDEXP_CACHE": str(home / "cache")}
            done = subprocess.run([sys.executable, "-m", "cdexp", *probe.args], cwd=work, env=env,
                                  capture_output=True)
            stdout, stderr = _normalize(done.stdout, work), _normalize(done.stderr, work)
            files = {p.relative_to(out).as_posix(): _sha256_file(p) for p in sorted(out.rglob("*")) if p.is_file()}
            results.append({"id": probe.id, "args": list(probe.args), "note": probe.note, "exit": done.returncode,
                            "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                            "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
                            "stdout": _text(stdout), "stderr": _text(stderr), "files": files,
                            # whether each was cut, by its bytes (the engineering review's D-213: a cut was judged by
                            # the kept text's characters, fewer than the bytes cut at in multi-byte output)
                            "stdout_cut": len(stdout) > TEXT_CAP, "stderr_cut": len(stderr) > TEXT_CAP,
                            "file_text": {name: _text(_normalize((out / name).read_bytes(), work))
                                          for name in files if (out / name).stat().st_size <= TEXT_CAP}})
            log(f"{probe.id}: exit {done.returncode}, {len(files)} file(s)")
    finally:
        remove_tree(work)    # long paths on Windows too (winpath)
    return {"build": build.stamp(), "platform": _platform(), "started": started, "images": images,
            "probes": results}


def _diff(a: str, b: str, label_a: str, label_b: str, lines: int = 12) -> list[str]:
    out = list(difflib.unified_diff(a.splitlines(), b.splitlines(), label_a, label_b, lineterm="", n=0))
    return out[:lines] + ([f"... {len(out) - lines} more line(s)"] if len(out) > lines else [])


def _cut(probe: dict, stream: str) -> bool:
    """Whether a probe's kept stream is only the start of it: then a difference past the cut cannot be ruled out, and
    equal kept texts prove nothing. A run saved before `stdout_cut` was recorded: any text of a quarter of the cap or
    more may have been cut (UTF-8 takes up to four bytes a character)."""
    if f"{stream}_cut" in probe:
        return bool(probe[f"{stream}_cut"])
    return len(probe[stream]) >= TEXT_CAP // 4


def compare(runs: list[dict], names: list[str]) -> dict:
    """Each difference between the first run and each other one, expected or not."""
    base, base_name = runs[0], names[0]
    differences = []
    for other, name in zip(runs[1:], names[1:]):
        if other["images"] != base["images"]:
            differences.append({"run": name, "probe": "-", "part": "images", "expected": None,
                                "detail": ["the images made from the fixtures differ: not the same test data"]})
        theirs = {p["id"]: p for p in other["probes"]}
        for mine in base["probes"]:
            p = theirs.get(mine["id"])
            if p is None:
                differences.append({"run": name, "probe": mine["id"], "part": "missing", "expected": None,
                                    "detail": ["not run"]})
                continue
            parts = []
            if p["exit"] != mine["exit"]:
                parts.append(("exit", [f"{mine['exit']} against {p['exit']}"], None))
            for stream in ("stdout", "stderr"):
                if p[f"{stream}_sha256"] != mine[f"{stream}_sha256"]:
                    a, b = _masked_stream(mine[stream]), _masked_stream(p[stream])
                    if a == b and not _cut(mine, stream) and not _cut(p, stream):
                        parts.append((stream, [], "only in " + STREAM_MASK))
                    else:
                        parts.append((stream, _diff(a, b, base_name, name), None))
            for path in sorted(set(mine["files"]) | set(p["files"])):
                if mine["files"].get(path) != p["files"].get(path):
                    if path not in mine["files"] or path not in p["files"]:
                        detail = [f"only in {base_name if path in mine['files'] else name}"]
                    else:
                        a, b = mine["file_text"].get(path), p["file_text"].get(path)
                        ma = _masked(path, a) if a is not None else None
                        mb = _masked(path, b) if b is not None else None
                        if ma is not None and ma == mb:
                            parts.append((path, [], "only in " + _mask_reason(path)))
                            continue
                        detail = _diff(ma if ma is not None else (a or "(large: not kept)"),
                                       mb if mb is not None else (b or "(large: not kept)"), base_name, name)
                    parts.append((path, detail, None))
            for part, detail, *why in parts:
                expected = (why[0] if why else None) or EXPECTED.get((mine["id"], part))
                differences.append({"run": name, "probe": mine["id"], "part": part, "expected": expected,
                                    "detail": detail})
    libraries = []
    for other, name in zip(runs[1:], names[1:]):
        a, b = base["build"].get("libraries", {}), other["build"].get("libraries", {})
        libraries += [f"{name}: {lib} {a.get(lib, '(absent)')} against {b.get(lib, '(absent)')}"
                      for lib in sorted(set(a) | set(b), key=str.lower) if a.get(lib) != b.get(lib)]
    return {"libraries_differ": libraries,
            "runs": [{"name": n, "build": r["build"]["version"], "platform": r["platform"]["system"],
                      "python": r["platform"]["python"], "zone": r["platform"]["zone"]} for r, n in zip(runs, names)],
            "same_build": len({r["build"]["commit"] for r in runs}) == 1,
            "probes": len(base["probes"]), "differences": differences,
            "unexpected": sum(1 for d in differences if d["expected"] is None)}


def compare_text(result: dict) -> str:
    lines = ["Runs:"]
    lines += [f"  {r['name']}: {r['build']} on {r['platform']}, Python {r['python']}, zone {'/'.join(r['zone'])}"
              for r in result["runs"]]
    if not result["same_build"]:
        lines.append("NOTE: the runs are of different builds, so a difference may be a change in the code")
    if result["libraries_differ"]:
        lines.append("Libraries that differ (a difference in output may come from one of them):")
        lines += [f"  {line}" for line in result["libraries_differ"]]
    lines.append("")
    for d in result["differences"]:
        lines.append(f"{d['run']}: {d['probe']} {d['part']}: " + (f"expected, {d['expected']}" if d["expected"]
                                                                    else "NOT EXPECTED"))
        lines += [f"    {line}" for line in d["detail"]]
    lines.append(f"{result['probes']} probe(s); {len(result['differences'])} difference(s), "
                 f"{result['unexpected']} not expected")
    return "\n".join(lines)
