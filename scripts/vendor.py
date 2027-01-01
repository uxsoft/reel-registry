#!/usr/bin/env python3
"""Turns an app that its vendor publishes outside GitHub, or on GitHub without checksums and
with file names that nobody can predict, into releases that mise can list and check.

mise finds versions only as GitHub releases. So for every recipe with a vendor.toml (see
schema/vendor.schema.json), this publishes a release "<version_prefix><version>" of this
registry when the vendor has a new version. The release holds none of the vendor's files:

  SHA256SUMS    the sha256 of the vendor's files, which mise compares with its download
  vendor.json   where the files are, and values for the recipe's template variables

A version counts once the vendor's signed apt index and its macOS feed both have it, or its
GitHub release has the files for every platform. The Linux file can also come from GitHub and
the macOS one from the feed. Run by
.github/workflows/watch.yml before watch.py, which then proposes the release like any other.
A release approves nothing: that is still up to the scan.

Needs yq, curl, gpg and gh on PATH. Takes the same environment as watch.py, without the cache.
"""

import dataclasses
import email.utils
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse
import xml.etree.ElementTree as ET

import watch
from watch import WatchError

ROOT = pathlib.Path(__file__).resolve().parent.parent
LINUX, MACOS = "linux/amd64", "darwin/arm64"
INDEX = "main/binary-amd64/Packages"
MAX_INDEX = 20 * 1024**2
MAX_FILE = 2 * 1024**3
SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
FILE_NAME = re.compile(r"^[A-Za-z0-9._+-]+\Z", re.ASCII)
VALUE = re.compile(r"^[A-Za-z0-9._-]{1,100}\Z", re.ASCII)


@dataclasses.dataclass
class Vendor:
    apt: dict | None
    macos: dict | None
    github: dict | None  # instead of apt, or of both
    folder: pathlib.Path

    @property
    def team_id(self):
        return (self.macos or self.github)["team_id"]


def read_vendor(folder):
    """The recipe's vendor.toml, or None for an app whose GitHub releases mise can use directly."""
    path = folder / "vendor.toml"
    if not path.exists():
        return None
    doc = tomllib.loads(path.read_text())
    return Vendor(doc.get("apt"), doc.get("macos"), doc.get("github"), folder)


# --- fetching -------------------------------------------------------------------------


def download(url, path, limit):
    if not url.startswith("https://"):
        raise WatchError(f"refusing to download {url!r}")
    command = [
        "curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "4", "--retry-all-errors",
        "--max-filesize", str(limit), "--max-time", "900", "-o", str(path), "--", url,
    ]  # fmt: skip
    out = subprocess.run(command, capture_output=True, text=True, errors="replace")
    if out.returncode:
        raise WatchError(f"could not download {url}: {out.stderr.strip()[-200:]}")
    if path.stat().st_size > limit:
        raise WatchError(f"{url} is over the size limit")


def fetch(url):
    with tempfile.TemporaryDirectory() as folder:
        path = pathlib.Path(folder) / "file"
        download(url, path, MAX_INDEX)
        return path.read_bytes()


# --- the apt repository ---------------------------------------------------------------


def verify_release(text, signature, key, fingerprint, now):
    """Checks that the pinned key signed the Release file, and that it isn't outdated. This is
    the pair Release and Release.gpg. InRelease holds both in one file, but Claude's has a bad
    signature (2026-12-26), although the text is the same."""
    with tempfile.TemporaryDirectory() as folder:
        home = pathlib.Path(folder)
        (home / "Release").write_bytes(text)
        (home / "Release.gpg").write_bytes(signature)
        gpg = ["gpg", "--homedir", str(home), "--batch", "--no-autostart", "--status-fd", "1"]
        out = subprocess.run([*gpg, "--import", str(key)], capture_output=True, text=True, errors="replace")
        # gpg can end with an error here just because there is no agent.
        if not re.search(r"^\[GNUPG:\] IMPORT_OK ", out.stdout, re.M):
            raise WatchError(f"gpg can't read {key.name}: {out.stderr.strip()[-200:]}")
        command = [*gpg, "--verify", str(home / "Release.gpg"), str(home / "Release")]
        out = subprocess.run(command, capture_output=True, text=True, errors="replace")
    status = [line.split()[1:] for line in out.stdout.splitlines() if line.startswith("[GNUPG:] ")]
    # The last field of VALIDSIG is the primary key. An expired or revoked key gives no GOODSIG.
    signers = {s[-1] for s in status if s and s[0] == "VALIDSIG"}
    if out.returncode or signers != {fingerprint} or not any(s and s[0] == "GOODSIG" for s in status):
        raise WatchError(f"the apt repository isn't signed by {fingerprint}")
    text = text.decode()
    valid_until = re.search(r"^Valid-Until: (.+)$", text, re.M)
    if valid_until and email.utils.parsedate_to_datetime(valid_until[1]).timestamp() < now:
        raise WatchError(f"the apt repository's signature ended on {valid_until[1]}")
    return text


def signed_sha256(release, name):
    """The sha256 the Release file gives for one of its files."""
    section = re.search(r"^SHA256:[ \t]*\n((?:[ \t].*\n?)+)", release, re.M)
    for line in section[1].splitlines() if section else ():
        parts = line.split()
        if len(parts) == 3 and parts[2] == name and SHA256.match(parts[0]):
            return parts[0]
    raise WatchError(f"the apt repository doesn't list {name}")


def apt_files(vendor):
    """The package's files in the signed apt index: {version: file}."""
    base = vendor.apt["url"].rstrip("/")
    key = vendor.folder / vendor.apt["key"]
    signed, signature = fetch(f"{base}/dists/stable/Release"), fetch(f"{base}/dists/stable/Release.gpg")
    release = verify_release(signed, signature, key, vendor.apt["fingerprint"], time.time())
    index = fetch(f"{base}/dists/stable/{INDEX}")
    if hashlib.sha256(index).hexdigest() != signed_sha256(release, INDEX):
        raise WatchError(f"{INDEX} doesn't match its signed sha256")
    files = {}
    for block in index.decode().split("\n\n"):
        fields = dict(re.findall(r"^([A-Za-z0-9-]+):[ \t]*(.*)$", block, re.M))
        if fields.get("Package") != vendor.apt["package"] or fields.get("Architecture") != "amd64":
            continue
        path, sha256 = fields["Filename"], fields["SHA256"]
        name = path.rsplit("/", 1)[-1]
        if path.startswith("/") or ".." in path or not FILE_NAME.match(name) or not SHA256.match(sha256):
            raise WatchError(f"unexpected entry for {clean(fields.get('Version'))} in {INDEX}")
        files[fields["Version"]] = {
            "platform": LINUX,
            "name": name,
            "url": f"{base}/{path}",
            "sha256": sha256,
            "size": int(fields["Size"]),
        }
    if not files:
        raise WatchError(f"the apt repository has no {vendor.apt['package']}")
    return files


# --- the macOS feed -------------------------------------------------------------------


def clean(text):
    return re.sub(r"[^ -~]+", " ", str(text))[:100]


def macos_urls(vendor):
    """The .zip of every version in the feed the app updates itself from: {version: url}."""
    feed = vendor.macos["feed"]
    raw = fetch(feed)
    if vendor.macos["kind"] == "sparkle":
        found = {}
        for item in ET.fromstring(raw).iter("item"):
            version = item.findtext("{http://www.andymatuschak.org/xml-namespaces/sparkle}shortVersionString")
            enclosure = item.find("enclosure")
            if version and enclosure is not None:
                found.setdefault(version, enclosure.get("url", ""))
    else:
        found = {r["version"]: r["updateTo"]["url"] for r in json.loads(raw)["releases"]}
    host = urllib.parse.urlsplit(feed).netloc
    for version, url in found.items():
        parts = urllib.parse.urlsplit(url)
        if (parts.scheme, parts.netloc) != ("https", host) or not FILE_NAME.match(url.rsplit("/", 1)[-1]):
            raise WatchError(f"unexpected address for {clean(version)} in the macOS feed: {clean(url)}")
    if not found:
        raise WatchError("the macOS feed lists no version")
    return found


def template_vars(vendor, url):
    """Values for the recipe's template variables, which are parts of the macOS address."""
    values = {}
    for name, pattern in vendor.macos.get("vars", {}).items():
        match = re.search(pattern, url)
        if not match or not VALUE.match(match[1]):
            raise WatchError(f"{clean(url)} has no {name}")
        values[name] = match[1]
    return values


# --- GitHub releases ------------------------------------------------------------------


def github_file(source, platform, release):
    """The release's file for a platform, or None while it isn't there."""
    pattern = source["assets"][platform]["pattern"]
    found = [a for a in release["assets"] if a.get("state", "uploaded") == "uploaded" and re.fullmatch(pattern, a["name"])]
    if not found:
        return None
    if len(found) > 1:
        raise WatchError(f"{clean(release['tag_name'])} has several files for {platform}: {', '.join(clean(a['name']) for a in found)}")
    asset = found[0]
    name, url, digest = asset["name"], asset["browser_download_url"], asset.get("digest") or ""
    if not VALUE.match(name) or not url.startswith(f"https://github.com/{source['repo']}/releases/download/"):
        raise WatchError(f"unexpected file {clean(url)}")
    sha256 = digest.removeprefix("sha256:")
    if not digest.startswith("sha256:") or not SHA256.match(sha256):
        raise WatchError(f"GitHub gives no sha256 for {name}")
    return {"platform": platform, "name": name, "url": url, "sha256": sha256, "size": asset["size"]}


def github_release(gh, recipe, source, versions=None):
    """The newest version that has every file, as (version, files, values for the recipe's
    variables). None when there is no new one. Only looks at the given versions, if any."""
    releases = {
        r["tag_name"].removeprefix("v"): r
        for r in gh.pages(f"/repos/{source['repo']}/releases?")
        if r["tag_name"].startswith("v") and not r["draft"] and not r["prerelease"]
        and (versions is None or r["tag_name"].removeprefix("v") in versions)
    }
    assets = source["assets"]
    while version := newest(recipe, releases):
        release = releases.pop(version.text)
        files = [github_file(source, platform, release) for platform in (LINUX, MACOS) if platform in assets]
        if all(files):
            return version, files, {assets[f["platform"]]["var"]: f["name"] for f in files if "var" in assets[f["platform"]]}
    return None


# --- the release ----------------------------------------------------------------------


def newest(recipe, versions):
    """The newest version that the allow-list doesn't decide on yet."""
    found = []
    for text in versions:
        version = watch.parse_version(text)
        if version is None or version.text != text or version.prerelease:
            continue
        if recipe.approved and version.key <= recipe.approved.key:
            continue
        if recipe.prefix + text not in recipe.yanked:
            found.append(version)
    return max(found, key=lambda v: v.key, default=None)


def sums(files):
    """The release's SHA256SUMS. approve.py works it out again to see if it was changed."""
    return "".join(f"{f['sha256']}  {f['name']}\n" for f in files)


def macos_file(url):
    """The feed gives no sha256, so the file has to be read once."""
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as folder:
        path = pathlib.Path(folder) / "file"
        download(url, path, MAX_FILE)
        with open(path, "rb") as f:
            sha256 = hashlib.file_digest(f, "sha256").hexdigest()
        return {"platform": MACOS, "name": url.rsplit("/", 1)[-1], "url": url, "sha256": sha256, "size": path.stat().st_size}


def upload(repo, tag, files):
    subprocess.run(["gh", "release", "upload", tag, "--repo", repo, *map(str, files)], check=True)


def publish(gh, repo, recipe, version, files, values):
    tag = recipe.prefix + version
    doc = {"schema": 1, "package": recipe.package, "version": version, "vars": values, "files": files}
    body = (
        f"{recipe.package} {version}, as its vendor publishes it. This release only holds checksums. "
        "The files come from the vendor:\n\n" + "".join(f"- {f['url']}\n" for f in files)
    )
    # A draft isn't listed. An earlier run may have left one behind.
    for old in gh.pages(f"/repos/{repo}/releases?"):
        if old["draft"] and old["tag_name"] == tag:
            gh.request("DELETE", f"/repos/{repo}/releases/{old['id']}")
    draft = gh.request(
        "POST",
        f"/repos/{repo}/releases",
        {"tag_name": tag, "target_commitish": "main", "name": f"{recipe.alias} {version}", "body": body, "draft": True},
    )
    with tempfile.TemporaryDirectory() as folder:
        sums_file, json_file = pathlib.Path(folder) / "SHA256SUMS", pathlib.Path(folder) / "vendor.json"
        sums_file.write_text(sums(files))
        json_file.write_text(json.dumps(doc, indent=2) + "\n")
        upload(repo, tag, [sums_file, json_file])
    gh.request("PATCH", f"/repos/{repo}/releases/{draft['id']}", {"draft": False, "make_latest": "false"})


def check(gh, repo, recipe, vendor, dry_run=False):
    """Handles one app and returns a line for the log."""
    macos = macos_urls(vendor) if vendor.macos else None
    if vendor.github:
        found = github_release(gh, recipe, vendor.github, macos)
        version = found and found[0]
    else:
        linux = apt_files(vendor)
        version = newest(recipe, linux.keys() & macos.keys())
    if version is None:
        return "no new version on both platforms"
    tag = recipe.prefix + version.text
    if gh.get(f"/repos/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}", ok_missing=True) is not None:
        return f"{tag} is already released"
    if dry_run:
        return f"would release {tag} (dry run)"
    if vendor.github:
        _, files, values = found
    else:
        files, values = [linux[version.text]], {}
    if macos:
        files = [*files, macos_file(macos[version.text])]
        values = values | template_vars(vendor, macos[version.text])
    publish(gh, repo, recipe, version.text, files, values)
    return f"released {tag}"


def run(root, gh, repo, only="", dry_run=False, log=print):
    """Checks every app that has a vendor.toml. Returns whether one failed."""
    failed = False
    for path in sorted(root.glob("pkgs/*/*/vendor.toml")):
        name = path.parent.relative_to(root / "pkgs").as_posix()
        if only and name.lower() != only.lower():
            continue
        try:
            pkg = watch.load_yaml(path.with_name("registry.yaml"))["packages"][0]
            recipe = watch.parse_recipe(pkg, {}, repo)
            log(f"{name}: {check(gh, repo, recipe, read_vendor(path.parent), dry_run)}")
        except watch.RateLimited as e:
            log(f"::warning::Stopped at {name}, the next run continues: {e}")
            break
        except Exception as e:  # noqa: BLE001: one app's failure must not stop the others
            failed = True
            log(f"::error::{name}: {' '.join(f'{type(e).__name__}: {e}'.split())}")
    return failed


def main():
    gh = watch.GitHub(os.environ.get("GITHUB_TOKEN", ""))
    repo = os.environ.get("GITHUB_REPOSITORY") or "uxsoft/reel-registry"
    only = os.environ.get("WATCH_PACKAGE", "").strip()
    return 1 if run(ROOT, gh, repo, only, os.environ.get("WATCH_DRY_RUN") == "true") else 0


if __name__ == "__main__":
    sys.exit(main())
