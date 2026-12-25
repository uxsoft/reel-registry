#!/usr/bin/env python3
"""Withdraws an approved version. Run by .github/workflows/yank.yml on the branch to change.

Removes the tag from the allow-list, adds the version_overrides entry that tells its users why
the install fails, notes the reason in the scan record, and pushes. Yanking the last approved
version leaves an empty list, so that a bad release can always be pulled at once.
Environment: APP (short name or owner/repo), VERSION (with or without the v), REASON, ACTOR,
GITHUB_REF_NAME.
"""

import json
import os
import re
import sys

import allowlist
import registry
import scan
from scan import ROOT, ScanError

ATTEMPTS = 5


def find(root, app, version):
    """(recipe path, package, tag) for what the maintainer typed."""
    for path, pkg in registry.recipes(root):
        package = f"{pkg['repo_owner']}/{pkg['repo_name']}"
        if app.lower() not in (package.lower(), *(a["name"].lower() for a in pkg.get("aliases") or [])):
            continue
        tags = allowlist.approved(pkg)
        for o in pkg.get("version_overrides") or []:
            if o.get("version_constraint", "").startswith("Version in"):
                tags += allowlist.approved(o)
        matches = [t for t in tags if version in (t, allowlist.version_of(pkg, t))]
        if len(set(matches)) != 1:
            raise ScanError(f"{package} {version} is not approved. Approved: {', '.join(tags) or 'nothing'}")
        return path, pkg, matches[0]
    raise ScanError(f"no recipe for {app}")


def yank(root, app, version, reason, by, now):
    """Edits the files under root and returns (package, tag, changed paths)."""
    path, pkg, tag = find(root, app, version)
    package, number = f"{pkg['repo_owner']}/{pkg['repo_name']}", allowlist.version_of(pkg, tag)
    path.write_text(allowlist.yank(path.read_text(), tag))
    record_path = root / allowlist.scan_path(package, number)
    if record_path.exists():
        record = json.loads(record_path.read_text())
    else:
        record = {
            "schema": 1, "package": package, "alias": pkg["aliases"][0]["name"],
            "version": number, "tag": tag, "verdict": "unscanned",
        }  # fmt: skip
    record["yank"] = {"reason": registry.reason_text(reason), "by": registry.person(by), "at": now}
    registry.write_json(record_path, record)
    registry.regenerate(root)
    return package, tag, [path, record_path, root / "registry.yaml"]


def main():
    branch = os.environ["GITHUB_REF_NAME"]
    if branch != "main" and not re.match(r"^test/[A-Za-z0-9._/-]+\Z", branch):
        raise ScanError(f"start this workflow on main, not on {branch}")
    app, version, reason = (os.environ[k].strip() for k in ("APP", "VERSION", "REASON"))
    for attempt in range(ATTEMPTS):
        registry.git(ROOT, "fetch", "-q", "origin", branch)
        registry.git(ROOT, "reset", "-q", "--hard", "FETCH_HEAD")
        package, tag, paths = yank(ROOT, app, version, reason, os.environ["ACTOR"], scan.utc_now())
        registry.git(ROOT, "add", "--", *paths)
        message = f"Yank {package} {tag}\n\n{registry.reason_text(reason)}\n\nYanked by {os.environ['ACTOR']}."
        registry.git(ROOT, "commit", "-q", "-m", message)
        try:
            registry.git(ROOT, "push", "-q", "origin", f"HEAD:refs/heads/{branch}")
        except ScanError as e:
            # Someone pushed first, for example an approval. Do it again on top of that.
            if attempt == ATTEMPTS - 1 or not re.search(r"fetch first|non-fast-forward|rejected|cannot lock", str(e)):
                raise
            continue
        registry.summary(f"{package} {tag} is yanked. mise refuses it once its copy of the registry is refreshed.")
        return


if __name__ == "__main__":
    try:
        main()
    except (ScanError, allowlist.AllowListError) as e:
        sys.exit(f"::error::{scan.clean(e)}")
