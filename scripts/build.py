#!/usr/bin/env python3
"""Gap builds: platforms that upstream doesn't ship, built by this registry (DESIGN.md §6).
Run by .github/workflows/build.yml.

  build.py plan             what to build. From CANDIDATE (candidates/<owner>/<repo>/<version>.json),
                            or by hand from RELEASE (<owner>/<repo>@<tag>).
  build.py describe <dir>   writes SHA256SUMS and build.json next to the archives in <dir>
  build.py publish <dir>    puts them into the release <repo>-v<version>

describe and publish read the plan from PLAN. Needs yq (mikefarah) and gh on PATH, and
GITHUB_TOKEN. publish also needs GH_TOKEN.
"""

import base64
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.parse

import allowlist
import scan
import watch
from scan import REPO, ROOT, ScanError

RUNNERS = {
    "linux/amd64": "ubuntu-22.04",  # glibc 2.35, so it also runs on older systems
    "darwin/arm64": "macos-15",
}
RELEASE = re.compile(r"^([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)@([0-9A-Za-z._/+-]+)\Z")


# --- what to build --------------------------------------------------------------------


def by_hand(gh, release, root=ROOT):
    """The candidate for a version that has no candidate file. This is the only place where
    a build resolves an upstream tag."""
    match = RELEASE.match(release)
    if not match or ".." in release:
        raise ScanError("release must look like <owner>/<repo>@<tag>")
    package, tag = match.groups()
    recipe = root / "pkgs" / package / "registry.yaml"
    if not recipe.is_file():
        raise ScanError(f"no recipe for {package}")
    pkg = allowlist.package_of(allowlist.parse(recipe.read_text()))
    version = watch.parse_version(tag, pkg.get("version_prefix") or "")
    if version is None:
        raise ScanError(f"{tag} isn't a version tag")
    path = f"candidates/{package}/{version.text}.json"
    if (root / path).exists():
        raise ScanError(f"{path} exists, so start this build with candidate={path}")
    candidate = {
        "package": package,
        "alias": pkg["aliases"][0]["name"],
        "new_version": version.text,
        "tag": tag,
        "commit": watch.resolve_commit(gh, package, tag),
        "assets": [],  # upstream's files don't matter here
    }
    return candidate, pkg


def make_plan(gh, candidate_path, release, root=ROOT):
    if bool(candidate_path) == bool(release):
        raise ScanError("give either candidate or release")
    if candidate_path:
        candidate, pkg, _ = scan.load_candidate(candidate_path, root)
    else:
        candidate, pkg = by_hand(gh, release, root)
    full = scan.make_plan(candidate, pkg, "")
    archives = [{"platform": a["platform"], "name": a["name"]} for a in full["archives"] if a["source"] == "gap-build"]
    script = f"builds/{candidate['package']}/build.sh"
    if archives and not (root / script).is_file():
        raise ScanError(f"{script} is missing")
    for a in archives:
        if a["platform"] not in RUNNERS:
            raise ScanError(f"build.yml has no runner for {a['platform']}")
    return {k: full[k] for k in ("package", "version", "tag", "commit", "gap_tag")} | {
        "archives": archives,
        "script": script,
        "from_candidate": bool(candidate_path),
    }


# --- the release ----------------------------------------------------------------------


def lists_on_main(gh, package):
    """(approved, yanked) tags. From main, because a PR branch can be out of date."""
    path = f"/repos/{REPO}/contents/pkgs/{package}/registry.yaml?ref=main"
    text = base64.b64decode(gh.get(path)["content"]).decode()
    pkg = allowlist.package_of(allowlist.parse(text))
    listed = allowlist.approved(pkg)
    for override in pkg.get("version_overrides") or []:
        if override.get("version_constraint", "").startswith("Version in"):
            listed += allowlist.tags_in(override["version_constraint"])
    return listed, allowlist.yanked(pkg)


def scanned_digests(gh, plan):
    """The digests of the gap archives that passed the scan, by name, for an approved version.
    None when main has no passed scan record of this commit that covers every gap archive."""
    path = allowlist.scan_path(plan["package"], plan["version"])
    file = gh.get(f"/repos/{REPO}/contents/{urllib.parse.quote(str(path))}?ref=main", ok_missing=True)
    if not file:
        return None
    try:
        record = json.loads(base64.b64decode(file["content"]))
        if record["verdict"] != "passed" or any(record[k] != plan[k] for k in ("package", "version", "tag", "commit")):
            return None
        digests = {a["name"]: a["sha256"] for a in record["archives"] if a["source"] == "gap-build"}
    except (ValueError, KeyError, TypeError) as e:
        raise ScanError(f"{path} on main isn't usable: {scan.clean(e)}") from e
    return digests if set(digests) == {a["name"] for a in plan["archives"]} and all(digests.values()) else None


def find_release(gh, tag):
    return gh.get(f"/repos/{REPO}/releases/tags/{urllib.parse.quote(tag, safe='')}", ok_missing=True)


def is_complete(gh, release, plan):
    """Whether the release already is this build: every gap archive from this commit."""
    view = plan | {"archives": [a | {"source": "gap-build"} for a in plan["archives"]]}
    try:
        build = scan.read_build(gh, release)
        digests = build and scan.check_build(build, release, view)
        if not digests:
            return False
        sums = next((a for a in release["assets"] if a["name"] == "SHA256SUMS"), None)
        text = scan.fetch_small(sums["browser_download_url"]).decode(errors="replace") if sums else ""
        return all(scan.checksum_in(text, a["name"]) == digests[a["platform"]] for a in plan["archives"])
    except (ScanError, KeyError, TypeError) as e:
        print(f"the release {plan['gap_tag']} isn't usable: {scan.clean(e)}")
        return False


def decide(gh, plan, built=None):
    """What may happen to the release: ("nothing" | "create" | "replace", the release).
    built is {archive name: sha256}, once the archives exist.

    An approved version is installable at once, so its release may only ever hold the archives
    that were scanned. Most builds aren't reproducible, so a rebuild rarely qualifies."""
    if not plan["archives"]:
        return "nothing", None
    approved, yanked = lists_on_main(gh, plan["package"])
    if plan["tag"] in yanked:
        raise ScanError(f"{plan['tag']} is yanked, so it isn't built")
    release = find_release(gh, plan["gap_tag"])
    if release is None:
        if plan["tag"] in approved:
            scanned = scanned_digests(gh, plan)
            if scanned is None:
                raise ScanError(
                    f"{plan['tag']} is approved, but main has no scan record for a gap build of {plan['commit']}, "
                    "so a new build would reach users unscanned"
                )
            if built is not None and built != scanned:
                raise ScanError(f"{plan['tag']} is approved, and this build isn't the one that was scanned")
        return "create", None
    if is_complete(gh, release, plan):
        return "nothing", release
    if plan["tag"] in approved:
        raise ScanError(
            f"{plan['tag']} is approved, so its release {plan['gap_tag']} is never changed, "
            f"but it isn't a complete build of {plan['commit']}"
        )
    return "replace", release


def check_still_current(gh, plan, branch, head_sha):
    """An older run must not overwrite the build of a newer candidate."""
    if not plan["from_candidate"]:
        return
    ref = gh.get(f"/repos/{REPO}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}", ok_missing=True)
    if not ref or ref["object"]["sha"] != head_sha:
        raise ScanError(f"{branch} has moved on since this build started")


def describe(plan, folder):
    """Writes SHA256SUMS and build.json for the archives that the build jobs made."""
    names = {a["name"] for a in plan["archives"]}
    found = {p.name for p in folder.iterdir()} - {"SHA256SUMS", "build.json"}
    if found != names:
        raise ScanError(f"expected the archives {sorted(names)}, got {sorted(found)}")
    archives = [a | {"sha256": scan.sha256_file(folder / a["name"])} for a in plan["archives"]]
    (folder / "SHA256SUMS").write_text("".join(f"{a['sha256']}  {a['name']}\n" for a in archives))
    build = {"schema": 1} | {k: plan[k] for k in ("package", "version", "commit")} | {"archives": archives}
    (folder / "build.json").write_text(json.dumps(build, indent=2) + "\n")


def notes(plan):
    source = f"https://github.com/{plan['package']}"
    text = (
        f"Built by reel-registry from [{plan['package']}]({source}) {plan['tag']}, commit "
        f"[`{plan['commit'][:12]}`]({source}/commit/{plan['commit']}), for platforms upstream doesn't ship. "
        "This is not an official upstream build.\n"
    )
    patches = sorted(p.name for p in (ROOT / plan["script"]).parent.glob("patches/*.patch"))
    if patches:
        text += f"\nPatched, see `{pathlib.PurePath(plan['script']).parent}/patches`: {', '.join(patches)}\n"
    return text + (
        f"\n```sh\ngh attestation verify <file> --repo {REPO} --signer-workflow {REPO}/.github/workflows/build.yml\n```\n"
    )


def upload(plan, files):
    subprocess.run(["gh", "release", "upload", plan["gap_tag"], "--repo", REPO, *map(str, files)], check=True)


def wait_until_live(gh, plan, files, sleep):
    """Compares GitHub's digests with our files. Downloading them instead would fail after a
    replacement, because the download servers can go on serving the old files for a while."""
    want = {f.name: scan.sha256_file(f) for f in files}
    for attempt in range(12):
        if attempt:
            sleep(5)
        release = find_release(gh, plan["gap_tag"])
        live = {a["name"]: scan.digest_of(a) for a in release["assets"]} if release else {}
        if live == want:
            return
    wrong = sorted(name for name in want.keys() | live.keys() if live.get(name) != want.get(name))
    raise ScanError(f"{plan['gap_tag']} isn't complete after the upload: {', '.join(wrong)}")


def publish(gh, plan, folder, branch, head_sha, sleep=time.sleep):
    check_still_current(gh, plan, branch, head_sha)
    archives = [folder / a["name"] for a in plan["archives"]]
    action, release = decide(gh, plan, {f.name: scan.sha256_file(f) for f in archives})
    if action == "nothing":
        return action
    title = f"{plan['package']} {plan['tag']}"
    if action == "create":
        # A draft can't be downloaded, so nobody sees half a release.
        for old in gh.pages(f"/repos/{REPO}/releases?"):
            if old["draft"] and old["tag_name"] == plan["gap_tag"]:
                gh.request("DELETE", f"/repos/{REPO}/releases/{old['id']}")
        body = {"tag_name": plan["gap_tag"], "target_commitish": "main", "name": title, "body": notes(plan), "draft": True}
        draft = gh.request("POST", f"/repos/{REPO}/releases", body)
        upload(plan, [*archives, folder / "SHA256SUMS", folder / "build.json"])
        gh.request("PATCH", f"/repos/{REPO}/releases/{draft['id']}", {"draft": False, "make_latest": "false"})
    else:
        # Scans trust a release only while build.json is there, so it goes first and comes last.
        for asset in sorted(release["assets"], key=lambda a: a["name"] != "build.json"):
            gh.request("DELETE", f"/repos/{REPO}/releases/assets/{asset['id']}")
        gh.request("PATCH", f"/repos/{REPO}/releases/{release['id']}", {"name": title, "body": notes(plan)})
        upload(plan, [*archives, folder / "SHA256SUMS"])
        upload(plan, [folder / "build.json"])
    wait_until_live(gh, plan, [*archives, folder / "SHA256SUMS", folder / "build.json"], sleep)
    return action


# --- commands -------------------------------------------------------------------------


def main(argv):
    gh = watch.GitHub(os.environ["GITHUB_TOKEN"])
    if argv[1:] == ["plan"]:
        plan = make_plan(gh, os.environ.get("CANDIDATE"), os.environ.get("RELEASE"))
        action, _ = decide(gh, plan)
        matrix = [a | {"runner": RUNNERS[a["platform"]]} for a in plan["archives"]]
        scan.output(plan=plan, build=str(action != "nothing").lower(), matrix=matrix)
        print(f"{plan['package']} {plan['tag']} at {plan['commit']}: {action}")
        return
    if len(argv) != 3 or argv[1] not in ("describe", "publish"):
        raise SystemExit(__doc__)
    plan, folder = json.loads(os.environ["PLAN"]), pathlib.Path(argv[2])
    if argv[1] == "describe":
        describe(plan, folder)
    else:
        action = publish(gh, plan, folder, os.environ["GITHUB_REF_NAME"], os.environ["GITHUB_SHA"])
        print(f"{plan['gap_tag']}: {action}")


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (ScanError, watch.WatchError, allowlist.AllowListError) as e:
        sys.exit(f"::error::{scan.clean(e)}")
