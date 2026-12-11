"""Submit the Python lock files to GitHub's dependency graph (its dependency-submission API).

GitHub reads requirements*.txt, not this repository's hashed locks (requirements.lock, requirements-test.lock: uv
pip compile --universal --generate-hashes), and its own pip submission gives package names without versions, so
Dependabot cannot match them to advisories. This gives every pinned package with its version: direct when
pyproject.toml names it, else indirect; runtime from requirements.lock, development from requirements-test.lock.
A package pinned at two versions under different environment markers is given at both.

    python3 tools/dependency_snapshot.py            # print the snapshot (nothing sent)
    python3 tools/dependency_snapshot.py --submit   # send it: needs GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_SHA,
                                                    # GITHUB_REF and GITHUB_RUN_ID (the workflow sets them)

Standard library only (the workflow runs on the runner's own Python). The locks are parsed by cdexp.release's
lock_entries, the parser the release checks use, which refuses a line it does not understand.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cdexp.release import lock_entries, normalize  # noqa: E402

LOCKS = {"requirements.lock": "runtime", "requirements-test.lock": "development"}
DETECTOR = {"name": "cdexp-lock-submission", "version": "1",
            "url": "https://github.com/AtomicGaryBusey/CloudDiskExplorer/blob/main/tools/dependency_snapshot.py"}
NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def direct_names(pyproject: Path) -> set[str]:
    """Every package pyproject.toml names: its dependencies and each optional group's."""
    project = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("project", {})
    requirements = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        requirements += group
    names = set()
    for requirement in requirements:
        m = NAME.match(requirement)
        if m:
            names.add(normalize(m.group(1)))
    return names


def manifests(root: Path = ROOT) -> dict:
    direct = direct_names(root / "pyproject.toml")
    out = {}
    for lock, scope in LOCKS.items():
        path = root / lock
        if not path.is_file():
            continue
        resolved = {}
        for name, entries in sorted(lock_entries(path.read_text(encoding="utf-8")).items()):
            for version in sorted({e["version"] for e in entries.values()}):
                resolved[f"{name}@{version}"] = {
                    "package_url": f"pkg:pypi/{name}@{version}",
                    "relationship": "direct" if name in direct else "indirect",
                    "scope": scope,
                }
        out[lock] = {"name": lock, "file": {"source_location": lock}, "resolved": resolved}
    return out


def snapshot(sha: str, ref: str, run_id: str, root: Path = ROOT) -> dict:
    return {
        "version": 0,
        "sha": sha,
        "ref": ref,
        "job": {"correlator": "cdexp-lock-submission", "id": run_id},
        "detector": DETECTOR,
        "scanned": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "manifests": manifests(root),
    }


def submit(body: dict, repository: str, token: str) -> dict:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repository}/dependency-graph/snapshots",
        data=json.dumps(body).encode("utf-8"), method="POST",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def main(argv: list[str]) -> int:
    if "--submit" not in argv:
        print(json.dumps(snapshot("0" * 40, "refs/heads/main", "0"), indent=2))
        return 0
    needed = ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF", "GITHUB_RUN_ID")
    missing = [n for n in needed if not os.environ.get(n)]
    if missing:
        print(f"not set: {', '.join(missing)}", file=sys.stderr)
        return 2
    body = snapshot(os.environ["GITHUB_SHA"], os.environ["GITHUB_REF"], os.environ["GITHUB_RUN_ID"])
    count = sum(len(m["resolved"]) for m in body["manifests"].values())
    answer = submit(body, os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
    print(f"submitted {count} packages from {', '.join(body['manifests'])}: {answer.get('result')} "
          f"({answer.get('message', '')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
