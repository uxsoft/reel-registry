#!/usr/bin/env python3
"""Scans a version candidate. Run by .github/workflows/scan.yml, one command per job.

  scan.py prepare <candidates/...json> <registry-dir>  resolve the archives, wait for gap builds
  scan.py static                                       checksums, signatures, malware, desktop files
  scan.py virustotal                                   needs VIRUSTOTAL_API_KEY
  scan.py source                                       lockfile advisories and Scorecard, only warn
  scan.py record <record.json>                         combine everything into the scan record

Jobs hand their results on as job outputs (small JSON strings), not as artifacts: the smoke
test runs the app itself, and must not be able to change what the other jobs found.

A check that didn't run counts as failed (see verdict_of). Everything from upstream, including
the candidate file, is untrusted: it is only ever data, and never part of a shell command.
"""

import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.parse
import zipfile

import allowlist
import vendor
import watch

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = os.environ.get("GITHUB_REPOSITORY") or "uxsoft/reel-registry"

# Only these can warn. A fail of any other check blocks the version.
ADVISORY = ("osv", "cargo-audit", "scorecard")
MAX_ACCEPTABLE_ENGINES = 2
DID_NOT_RUN = "did not run"
NO_RUNNER = "GitHub had no free runner"

MAX_ARCHIVE = 2 * 1024**3
MAX_TREE = 8 * 1024**3
MAX_FILES = 200_000
MAX_FINDINGS = 40
GAP_WAIT = 90 * 60
GAP_POLL = 30
VT_LIMIT = 600 * 1024**2  # VirusTotal takes at most 650 MB
APPIMAGE = "appimage"
CLOSED_SOURCE = "the vendor doesn't publish the source"

UBUNTU = "22.04"  # the oldest one reel supports. An app can need a newer one ([scan] ubuntu)
SMOKE = {
    "linux/amd64": [("ubuntu-24.04", "ubuntu:{ubuntu}"), ("ubuntu-24.04", "archlinux:latest")],
    "linux/arm64": [("ubuntu-24.04-arm", "ubuntu:{ubuntu}")],
    "darwin/arm64": [("macos-15", "")],
}
LOCKFILES = (
    "Cargo.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock",
    "go.mod", "uv.lock", "poetry.lock", "Gemfile.lock",
)  # fmt: skip


class ScanError(Exception):
    """A check failed, with a reason to show."""


# --- results --------------------------------------------------------------------------


def clean(text, limit=300):
    """Untrusted text as one printable line."""
    text = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+", " ", str(text)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def is_blocking(check_id):
    return check_id.split(":")[0] not in ADVISORY


def finding(id, message, severity=None, engines=None):
    out = {"id": clean(id, 200), "message": clean(message)}
    if severity:
        out["severity"] = clean(severity, 40)
    if engines is not None:
        out["engines"] = engines
    return out


def result(check_id, status, summary, findings=(), tool=None):
    findings = list(findings)
    if len(findings) > MAX_FINDINGS:
        more = len(findings) - MAX_FINDINGS
        findings = findings[:MAX_FINDINGS] + [finding("more", f"{more} more findings, see the run's log")]
    out = {
        "id": check_id,
        "status": status,
        "blocking": is_blocking(check_id),
        "summary": clean(summary),
        "findings": findings,
    }
    if tool:
        out["tool"] = clean(tool, 80)
    return out


def attempt(check_id, function, *args):
    """Runs one check. Whatever goes wrong in it makes it fail."""
    try:
        return function(check_id, *args)
    except Exception as e:  # noqa: BLE001: fail closed
        reason = str(e) if isinstance(e, (ScanError, watch.WatchError)) else f"{type(e).__name__}: {e}"
        status = "fail" if is_blocking(check_id) else "warn"
        return result(check_id, status, reason)


def expected_checks(plan):
    """Every check that must have a result before the version can pass."""
    ids = ["gap-build"] if plan["gap_tag"] else []
    for a in plan["archives"]:
        ids += [f"{check}:{a['platform']}" for check in ("checksum", "provenance", "clamav", "yara", "files", "virustotal")]
    ids += [smoke_id(leg) for leg in smoke_legs(plan)]
    return ids + list(ADVISORY)


def verdict_of(checks, expected):
    """(verdict, blockers): passed only if every expected check is there and none blocks."""
    ids = [c["id"] for c in checks]
    if len(ids) != len(set(ids)):
        raise ScanError("duplicate check results")
    blockers = [c for c in checks if c["status"] == "fail" and is_blocking(c["id"])]
    missing = [i for i in expected if i not in ids]
    blockers += [result(i, "fail", DID_NOT_RUN) for i in missing if is_blocking(i)]
    return ("blocked" if blockers else "passed"), blockers


def acceptable(check):
    """Whether a maintainer may accept this blocker: 1-2 VirusTotal engines, nothing else."""
    findings = check["findings"]
    return (
        check["id"].startswith("virustotal:")
        and bool(findings)
        and all(0 < f.get("engines", 0) <= MAX_ACCEPTABLE_ENGINES for f in findings)
    )


# --- the plan: which files a version consists of --------------------------------------


def render(template, values):
    """The part of aqua's templates that recipes here use."""

    def replace(match):
        function, name = match[1], match[2]
        if name not in values:
            raise ScanError(f"unsupported template {match[0]!r}")
        value = values[name]
        return value.removeprefix("v") if function else value

    out = re.sub(r"\{\{\s*(trimV\s+)?\.((?:Vars\.)?[A-Za-z_]+)\s*\}\}", replace, template)
    if "{{" in out:
        raise ScanError(f"unsupported template {template!r}")
    return out


def resolve_archive(pkg, tag, target, variables=None):
    """What aqua downloads for a target: the recipe with the target's override applied.
    variables: values for the recipe's vars, which differ per version."""
    override = watch.override_for(pkg, target)
    merged = {**pkg, **override}
    replacements = {**(pkg.get("replacements") or {}), **(override.get("replacements") or {})}
    goos, goarch = target.split("/")
    prefix = pkg.get("version_prefix") or ""
    values = {
        "Version": tag,
        "SemVer": tag.removeprefix(prefix),
        "GOOS": goos,
        "GOARCH": goarch,
        "OS": replacements.get(goos, goos),
        "Arch": replacements.get(goarch, goarch),
        "Format": merged.get("format", "raw"),
    }
    values |= {f"Vars.{v['name']}": str(v.get("default", "")) for v in pkg.get("vars") or []}
    values |= {f"Vars.{name}": value for name, value in (variables or {}).items()}
    package = f"{pkg['repo_owner']}/{pkg['repo_name']}"
    if merged["type"] == "github_release":
        name = render(merged["asset"], values)
        url = f"https://github.com/{package}/releases/download/{urllib.parse.quote(tag, safe='')}/{urllib.parse.quote(name)}"
    elif merged["type"] == "http":
        url = render(merged["url"], values)
        name = url.rsplit("/", 1)[1]
    else:
        raise ScanError(f"package type {merged['type']!r} is not supported by the scan")
    values["Asset"] = name
    checksum = merged.get("checksum") or {}
    checksum_name = None
    if checksum.get("enabled", True) and checksum.get("algorithm", "sha256") == "sha256":
        if checksum.get("type") == "github_release":
            checksum_name = render(checksum["asset"], values)
        elif checksum.get("type") == "http":
            checksum_url = render(checksum["url"], values)
            if checksum_url.rsplit("/", 1)[0] == url.rsplit("/", 1)[0]:
                checksum_name = checksum_url.rsplit("/", 1)[1]
    programs = merged.get("files") or [{"name": pkg["repo_name"]}]
    # Several commands may start the same file.
    files = list(dict.fromkeys(render(f.get("src") or f["name"], values) for f in programs))
    return {
        "platform": target,
        "name": name,
        "url": url,
        "format": values["Format"],
        "checksum_name": checksum_name,
        "files": files,
        "program": programs[0]["name"],
    }


def gap_release_tag(url):
    """The tag when the URL is a file of this registry's releases, else None."""
    match = re.match(rf"^https://github\.com/{re.escape(REPO)}/releases/download/([A-Za-z0-9._+-]+)/[A-Za-z0-9._+-]+\Z", url)
    return match[1] if match else None


def load_candidate(path, root=ROOT):
    """Reads the candidate and checks what its JSON Schema can't."""
    if not re.match(r"^candidates/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/[0-9A-Za-z.+-]+\.json\Z", path) or ".." in path:
        raise ScanError(f"unexpected candidate path {path!r}")
    file = root / path
    if file.is_symlink() or not file.is_file() or file.resolve() != root.resolve() / path:
        raise ScanError(f"{path} is not a regular file")
    raw = file.read_bytes()
    c = json.loads(raw)
    if path != f"candidates/{c['package']}/{c['new_version']}.json":
        raise ScanError("the candidate's path doesn't match its package and version")
    recipe = root / "pkgs" / c["package"] / "registry.yaml"
    if not recipe.is_file():
        raise ScanError(f"no recipe for {c['package']}")
    pkg = allowlist.package_of(allowlist.parse(recipe.read_text()))
    if allowlist.package_name(pkg) != c["package"]:
        raise ScanError("the recipe is for another package")
    source = watch.parse_recipe(pkg, {}, REPO).repo
    if ("vendor" in c) != (vendor.read_vendor(recipe.parent) is not None) or ("vendor" in c) != (source != c["package"]):
        raise ScanError("only a recipe with a vendor.toml has files from its vendor, and its releases are in this registry")
    version = watch.parse_version(c["tag"], pkg.get("version_prefix") or "")
    if version is None or version.text != c["new_version"]:
        raise ScanError("the candidate's tag and version don't match")
    if not watch.SHA.match(c["commit"]):
        raise ScanError("invalid commit")
    if sorted(c["gap_platforms"]) != sorted(watch.gap_platforms(pkg, REPO)):
        raise ScanError("gap_platforms doesn't match the recipe")
    base = f"https://github.com/{source}/releases/download/"
    if not all(a["url"].startswith(base) for a in c["assets"]):
        raise ScanError("an asset isn't from the upstream repository")
    return c, pkg, hashlib.sha256(raw).hexdigest()


def digest_of(asset):
    digest = asset.get("digest") or ""
    return digest.removeprefix("sha256:") if re.match(r"^sha256:[0-9a-f]{64}\Z", digest) else None


def make_plan(candidate, pkg, candidate_sha256):
    assets = {a["name"]: a for a in candidate["assets"]}
    from_vendor = candidate.get("vendor") or {"vars": {}, "files": []}
    vendor_files = {f["platform"]: f for f in from_vendor["files"]}
    archives, gap_tags = [], set()
    for target in watch.supported_targets(pkg):
        a = resolve_archive(pkg, candidate["tag"], target, from_vendor["vars"])
        a |= {"source": "upstream", "sha256": None, "checksum_url": None, "error": None}
        gap = gap_release_tag(a["url"])
        if gap:
            gap_tags.add(gap)
            a["source"] = "gap-build"
            if a["checksum_name"]:
                a["checksum_url"] = a["url"].rsplit("/", 1)[0] + "/" + a["checksum_name"]
        elif "vendor" in candidate:
            # The address comes from the reviewed recipe. The candidate only has to agree.
            a["source"] = "vendor"
            file, checksum = vendor_files.get(target), assets.get("SHA256SUMS")
            if file is None or file["url"] != a["url"]:
                a["error"] = f"the recipe expects {a['url']}, but the vendor has {file and file['url']}"
            else:
                a["sha256"], a["checksum_url"], a["checksum_name"] = file["sha256"], checksum and checksum["url"], "SHA256SUMS"
        elif a["name"] not in assets:
            a["error"] = f"upstream didn't publish {a['name']}"
        else:
            a["url"], a["sha256"] = assets[a["name"]]["url"], digest_of(assets[a["name"]])
            checksum = assets.get(a["checksum_name"])
            a["checksum_url"] = checksum and checksum["url"]
        archives.append(a)
    if len(gap_tags) > 1:
        raise ScanError("the recipe uses several gap releases for one version")
    names = {a["name"] for a in archives}
    signatures = [
        a["name"]
        for a in candidate["assets"]
        if re.search(r"\.(sigstore|sigstore\.json|bundle|sig|asc|minisig|pem|crt|cert|intoto\.jsonl)$", a["name"])
    ]
    return {
        "package": candidate["package"],
        "alias": candidate["alias"],
        "version": candidate["new_version"],
        "tag": candidate["tag"],
        "commit": candidate["commit"],
        "candidate_sha256": candidate_sha256,
        "gap_tag": next(iter(gap_tags), None),
        "vars": from_vendor["vars"],
        "ubuntu": ubuntu_of(read_sidecar(candidate["package"])),
        "archives": archives,
        "signatures": {n: assets[n]["url"] for n in signatures if n not in names},
    }


# --- gap builds -----------------------------------------------------------------------


def read_build(gh, release):
    """The release's build.json, or None while there is none."""
    asset = next((a for a in release["assets"] if a["name"] == "build.json"), None)
    if asset is None:
        return None
    raw = fetch_small(asset["browser_download_url"])
    if digest_of(asset) and hashlib.sha256(raw).hexdigest() != digest_of(asset):
        return None  # replaced while we were reading it
    try:
        return json.loads(raw)
    except ValueError as e:
        raise ScanError(f"build.json is not JSON: {e}") from e


def check_build(build, release, plan):
    """The digests of the gap archives, once build.json is for this commit. Raises when it
    contradicts the release."""
    if not isinstance(build, dict) or build.get("commit") != plan["commit"]:
        return None
    if build.get("package") != plan["package"] or build.get("version") != plan["version"]:
        raise ScanError("build.json is for another package or version")
    built = {a["platform"]: a for a in build["archives"]}
    assets = {a["name"]: a for a in release["assets"]}
    digests = {}
    for a in plan["archives"]:
        if a["source"] != "gap-build":
            continue
        entry = built.get(a["platform"])
        if entry is None:
            return None  # doesn't cover every gap platform yet
        if entry["name"] != a["name"] or a["name"] not in assets:
            raise ScanError(f"build.json and the recipe name different files for {a['platform']}")
        if not re.match(r"^[0-9a-f]{64}\Z", str(entry["sha256"])) or digest_of(assets[a["name"]]) != entry["sha256"]:
            raise ScanError(f"{a['name']} doesn't match its digest in build.json")
        digests[a["platform"]] = entry["sha256"]
    return digests


def wait_for_gap(gh, plan, head_sha, has_build_workflow, sleep=time.sleep, now=time.monotonic):
    """Waits until the gap release is built from the candidate's commit, and returns the
    digests. After a tag move the release still holds the previous build, so its existence
    alone means nothing."""
    deadline, finished = now() + GAP_WAIT, 0
    path = f"/repos/{REPO}/releases/tags/{urllib.parse.quote(plan['gap_tag'], safe='')}"
    while True:
        release = gh.get(path, ok_missing=True)
        build = read_build(gh, release) if release else None
        digests = check_build(build, release, plan) if build is not None else None
        if digests is not None:
            return digests
        if build is None:
            state = "has no build.json"
        elif build.get("commit") != plan["commit"]:
            state = f"was built from {clean(build.get('commit'), 64)}, not from {plan['commit']}"
        else:
            state = "doesn't cover every gap platform"
        state = f"gap build missing: release {plan['gap_tag']} {state if release else 'does not exist'}"
        if not has_build_workflow:
            raise ScanError(f"{state}, and there is no build.yml to build it")
        runs = gh.get(
            f"/repos/{REPO}/actions/workflows/build.yml/runs?head_sha={head_sha}&event=workflow_dispatch&per_page=1",
            ok_missing=True,
        )
        run = next(iter((runs or {}).get("workflow_runs", [])), None)
        if run and run["status"] == "completed":
            if run["conclusion"] != "success":
                raise ScanError(f"{state}, and build.yml ended with {run['conclusion']}: {run['html_url']}")
            finished += 1
            if finished > 3:  # it had time to show up in the API
                raise ScanError(f"{state}, although build.yml succeeded")
        if now() >= deadline:
            raise ScanError(f"{state} after {GAP_WAIT // 60} minutes")
        sleep(GAP_POLL)


# --- running tools and fetching files -------------------------------------------------


def run(*command, env=None, cwd=None, timeout=1800, ok=(0,)):
    """Runs a tool with untrusted data as arguments only."""
    out = subprocess.run(
        [str(c) for c in command], capture_output=True, text=True, errors="replace", cwd=cwd, timeout=timeout,
        # aqua finds its tools through this repo's aqua.yaml, whatever the working directory.
        env={**os.environ, "AQUA_GLOBAL_CONFIG": str(ROOT / "aqua.yaml"), **(env or {})},
    )  # fmt: skip
    if out.returncode not in ok:
        detail = (out.stderr.strip() or out.stdout.strip())[-250:]
        raise ScanError(f"{pathlib.Path(str(command[0])).name} failed ({out.returncode}): {detail}")
    return out


def download(url, path, limit=MAX_ARCHIVE, prefix="https://github.com/"):
    if not url.startswith(prefix):
        raise ScanError(f"refusing to download {url!r}")
    run(
        "curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "4", "--retry-all-errors",
        "--max-filesize", limit, "--max-time", "1200", "-o", path, "--", url,
    )  # fmt: skip
    if path.stat().st_size > limit:
        raise ScanError("the file is over the size limit")


def fetch_small(url):
    with tempfile.TemporaryDirectory() as folder:
        path = pathlib.Path(folder) / "file"
        download(url, path, 5 * 1024**2)
        return path.read_bytes()


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def checksum_in(text, name):
    """The sha256 for a file from a checksum file, or None."""
    lines = [line.split() for line in text.splitlines() if line.strip()]
    for parts in lines:
        if len(parts) == 2 and parts[1].lstrip("*").rsplit("/", 1)[-1] == name:
            return parts[0].lower()
    return lines[0][0].lower() if len(lines) == 1 and len(lines[0]) == 1 else None


def extract_zip(archive, target):
    """7-Zip refuses the links that a macOS framework is full of, where one leads through
    another. Here links come last, so nothing is ever written through one."""
    base, links = target.resolve(), []
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        if len(entries) > MAX_FILES or sum(e.file_size for e in entries) > MAX_TREE:
            raise ScanError("the archive is over the size limit when unpacked")
        for entry in entries:
            path = base / entry.filename
            if entry.filename.startswith("/") or ".." in pathlib.PurePosixPath(entry.filename).parts:
                raise ScanError(f"{entry.filename} leads out of the archive")
            if entry.is_dir():
                path.mkdir(parents=True, exist_ok=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if stat.S_ISLNK(entry.external_attr >> 16):
                if entry.file_size > 4096:
                    raise ScanError(f"{entry.filename} is not a valid link")
                links.append((path, z.read(entry).decode()))
                continue
            with z.open(entry) as source, open(path, "xb") as out:
                shutil.copyfileobj(source, out, 1024**2)
    for path, link in links:
        path.symlink_to(link)
    for path, link in links:
        if link.startswith("/") or not path.resolve().is_relative_to(base):
            raise ScanError(f"the link {path.relative_to(base)} leads out of the archive")


def extract(archive, kind, target):
    """Unpacks without following anything out of the target folder, within size limits."""
    target.mkdir()
    if kind in ("tar.gz", "tgz", "tar.xz", "txz", "tar.bz2", "tbz2", "tar"):
        with tarfile.open(archive) as tar:
            count = size = 0
            for member in tar:
                count, size = count + 1, size + member.size
                if count > MAX_FILES or size > MAX_TREE:
                    raise ScanError("the archive is over the size limit when unpacked")
            tar.extractall(target, filter="data")
        return target
    if kind == "zip":
        extract_zip(archive, target)
        return target
    if kind != "dmg":
        raise ScanError(f"unpacking {kind!r} is not supported by the scan")
    listing = run("7zz", "l", "-slt", "-ba", "--", archive).stdout
    sizes = [int(s) for s in re.findall(r"^Size = (\d+)$", listing, re.M)]
    if len(sizes) > MAX_FILES or sum(sizes) > MAX_TREE:
        raise ScanError("the archive is over the size limit when unpacked")
    run("7zz", "x", "-y", f"-o{target}", "--", archive)
    # 7-Zip puts everything in a folder named after the volume, but not for APFS (Ghostty).
    inside = [p for p in target.iterdir() if p.is_dir() and not p.is_symlink()]
    if any(p.suffix == ".app" for p in inside):
        return target
    if len(inside) != 1:
        raise ScanError("the disk image doesn't hold exactly one volume")
    return inside[0]


def extract_deb(archive, deb, target):
    """What reel makes of a .deb (reel.toml's [linux.deb]): the package's files in deb/, and
    the program under the name of the file mise saved. The package's scripts never run."""
    target.mkdir()
    data = target.with_name("data.tar")
    with open(data, "wb") as f:
        out = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(archive)], stdout=f, stderr=subprocess.PIPE, timeout=1800)
    if out.returncode:
        raise ScanError(f"dpkg-deb failed: {out.stderr.decode(errors='replace').strip()[-250:]}")
    extract(data, "tar", target / "deb")
    data.unlink()
    (target / deb["file"]).symlink_to(pathlib.Path("deb") / deb["program"])
    return target


def appimage_offset(path):
    """Where the file system in an AppImage starts, and which one it is: right after its ELF
    program. None when the file isn't an AppImage."""
    with open(path, "rb") as f:
        header = f.read(64)
        if len(header) < 64 or header[:6] != b"\x7fELF\x02\x01" or header[8:11] != b"AI\x02":
            return None
        sections, size, count = *struct.unpack_from("<Q", header, 0x28), *struct.unpack_from("<HH", header, 0x3A)
        offset = sections + size * count
        f.seek(offset)
        magic = f.read(6)
    if magic[:4] == b"hsqs":
        return offset, "squashfs"
    if magic == b"DWARFS":
        return offset, "dwarfs"
    raise ScanError("the AppImage has no squashfs or DwarFS file system after its program")


def extract_appimage(archive, offset, system, name, target):
    """The AppImage as mise saves it, and its contents in appimage/, for the malware scanners.
    The AppImage doesn't run."""
    unpack_files = extract_squashfs if system == "squashfs" else extract_dwarfs
    count = unpack_files(archive, offset, target)
    shutil.copyfile(archive, target / name)
    print(f"  unpacked {count} files from the AppImage", flush=True)
    return target


def extract_squashfs(archive, offset, target):
    listing = run("unsquashfs", "-lln", "-o", offset, archive).stdout
    entries = re.findall(r"^([a-z-])[rwxsStT-]{9} +\d+/\d+ +(\d+(?:, *\d+)?) ", listing, re.M)
    if not entries or {kind for kind, _ in entries} - set("-dl"):
        raise ScanError("the AppImage holds something else than files, folders and links")
    if len(entries) > MAX_FILES or sum(int(size) for _, size in entries) > MAX_TREE:
        raise ScanError("the archive is over the size limit when unpacked")
    target.mkdir()
    run("unsquashfs", "-no-progress", "-no-xattrs", "-o", offset, "-d", target / APPIMAGE, archive)
    return len(entries)


def extract_dwarfs(archive, offset, target):
    info = json.loads(run("dwarfsck", "--json", "-d", "metadata_summary", "-i", archive, "-O", offset).stdout)
    if info["inode_count"] > MAX_FILES or info["original_filesystem_size"] > MAX_TREE:
        raise ScanError("the archive is over the size limit when unpacked")
    target.mkdir()
    (target / APPIMAGE).mkdir()
    run("dwarfsextract", "-i", archive, "-O", offset, "-o", target / APPIMAGE)
    # Hard links and the image's own numbers can hide some, so count again.
    modes = [p.lstat() for p in (target / APPIMAGE).rglob("*")]
    if not modes or not all(stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode) for s in modes):
        raise ScanError("the AppImage holds something else than files, folders and links")
    if len(modes) > MAX_FILES or sum(s.st_size for s in modes) > MAX_TREE:
        raise ScanError("the archive is over the size limit when unpacked")
    return len(modes)


def copy_program(archive, name, target):
    """A program that upstream publishes as it is, under the name mise saves it with."""
    with open(archive, "rb") as f:
        if f.read(4) != b"\x7fELF":
            raise ScanError("a file that isn't an archive must be a Linux program")
    target.mkdir()
    (target / name).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive, target / name)
    return target


def appimage_programs(tree):
    """The programs and libraries in an AppImage. VirusTotal's engines may not look inside it."""
    found = {}
    for path in sorted((tree / APPIMAGE).rglob("*")):
        if path.is_file() and not path.is_symlink():
            with open(path, "rb") as f:
                if f.read(4) == b"\x7fELF":
                    found.setdefault(sha256_file(path), path.relative_to(tree).as_posix())
    return list(found.values())


def command_of(package):
    return ((read_sidecar(package) or {}).get("macos") or {}).get("command")


def programs(plan, a):
    """The programs users start. With [macos.command], the recipe names the whole .app instead."""
    command = command_of(plan["package"]) if a["platform"].startswith("darwin/") else None
    return [command["program"]] if command else a["files"]


def deb_of(package):
    return ((read_sidecar(package) or {}).get("linux") or {}).get("deb")


def unpack(plan, a, path, target):
    deb = deb_of(plan["package"])
    if deb and a["platform"].startswith("linux/"):
        if a["format"] != "raw" or a["files"] != [deb["file"]]:
            raise ScanError("the recipe must save the .deb as it is, under the name in reel.toml's [linux.deb]")
        return extract_deb(path, deb, target)
    if a["format"] == "raw" and len(a["files"]) == 1:
        if found := appimage_offset(path):
            return extract_appimage(path, *found, a["files"][0], target)
        return copy_program(path, a["files"][0], target)
    return extract(path, a["format"], target)


def inside(root, relative, kind="file"):
    """A path in the unpacked tree that exists and doesn't lead out of it."""
    path, base = root / relative, root.resolve()
    real = path.resolve()
    if not real.is_relative_to(base) or not (real.is_file() if kind == "file" else real.is_dir()):
        raise ScanError(f"{relative} is missing from the archive")
    return real


def fetch_archive(a, work):
    """Downloads one archive and returns (path, sha256)."""
    if a["error"]:
        raise ScanError(a["error"])
    work.mkdir(parents=True)
    path = work / "archive"
    # A vendor file's address is the recipe's, and its sha256 is known already.
    download(a["url"], path, prefix="https://" if a["source"] == "vendor" and a["sha256"] else "https://github.com/")
    digest = sha256_file(path)
    if a["sha256"] and digest != a["sha256"]:
        raise ScanError(f"sha256 {digest} differs from the recorded {a['sha256']}")
    return path, digest


# --- static checks --------------------------------------------------------------------


def check_checksum(check_id, a, digest):
    if not a["checksum_url"]:
        raise ScanError("no sha256 checksum file for this archive")
    listed = checksum_in(fetch_small(a["checksum_url"]).decode(errors="replace"), a["name"])
    if listed is None:
        raise ScanError(f"{a['checksum_name']} doesn't list {a['name']}")
    if listed != digest:
        raise ScanError(f"{a['checksum_name']} says {listed}, but the file is {digest}")
    return result(check_id, "pass", f"sha256 {digest} matches {a['checksum_name']}" + (" and GitHub's digest" if a["sha256"] and a["source"] != "vendor" else ""))


SLSA_PROVENANCE = "https://slsa.dev/provenance/v1"


def has_attestation(gh, repo, digest, predicate=None):
    """Whether GitHub has an attestation for this file, of any kind or of one kind."""
    query = f"?predicate_type={urllib.parse.quote(predicate, safe='')}" if predicate else ""
    reply = gh.get(f"/repos/{repo}/attestations/sha256:{digest}{query}", ok_missing=True)
    return bool(reply and reply.get("attestations"))


def verify_attestation(gh, repo, tag, path, digest):
    """Verifies what GitHub attests about a file: "build" when it says which workflow built it,
    "release" when it only says that the file belongs to the tag's immutable release, which
    GitHub does by itself. None when there is no attestation. Any other kind fails."""
    if has_attestation(gh, repo, digest, SLSA_PROVENANCE):
        run("gh", "attestation", "verify", path, "--repo", repo)
        return "build"
    if has_attestation(gh, repo, digest):
        run("gh", "release", "verify-asset", tag, path, "--repo", repo)
        return "release"
    return None


RELEASE_ONLY = "GitHub's release attestation verifies, but upstream publishes no build provenance"


def keyless(bundle):
    """Whether a sigstore bundle carries a certificate, so that the signer can be checked."""
    try:
        doc = json.loads(bundle.read_text())
    except (ValueError, OSError):
        return False
    material = doc.get("verificationMaterial") or {}
    return bool(material.get("certificate") or material.get("x509CertificateChain") or doc.get("cert"))


def github_provenance(check_id, gh, source, a, plan, path, digest):
    """Upstream's release must still hold the file that SHA256SUMS was made from."""
    tag = "v" + plan["version"]
    release = gh.get(f"/repos/{source['repo']}/releases/tags/{urllib.parse.quote(tag, safe='')}", ok_missing=True)
    file = release and vendor.github_file(source, a["platform"], release)
    if not file or (file["url"], file["sha256"]) != (a["url"], digest):
        raise ScanError(f"upstream's release now has {file['sha256'] + ' at ' + file['url'] if file else 'no such file'}")
    attested = verify_attestation(gh, source["repo"], tag, path, digest)
    if attested == "build":
        return result(check_id, "pass", "verified: GitHub attestation", tool="gh attestation verify")
    if attested == "release":
        return result(check_id, "warn", RELEASE_ONLY, tool="gh release verify-asset")
    return result(check_id, "warn", "matches GitHub's digest, but upstream publishes no attestation or signature")


def vendor_provenance(check_id, gh, a, plan, path, digest):
    """The vendor's signed apt index must still give this sha256. It may list only the newest
    version, so a missing one is no failure: vendor.py checked it when it came out."""
    source = vendor.read_vendor(ROOT / "pkgs" / plan["package"])
    if source.github and a["platform"] in source.github["assets"]:
        return github_provenance(check_id, gh, source.github, a, plan, path, digest)
    if a["platform"] != vendor.LINUX:
        return result(check_id, "warn", "the vendor publishes no checksum. The smoke test checks Apple's signature.")
    listed = vendor.apt_files(source).get(plan["version"])
    if listed is None:
        return result(check_id, "warn", "the vendor's signed apt index doesn't list this version any more")
    if (listed["url"], listed["sha256"]) != (a["url"], digest):
        raise ScanError(f"the vendor's signed apt index now has {listed['sha256']} at {listed['url']}")
    return result(check_id, "pass", f"listed in the vendor's apt index, signed by {source.apt['fingerprint']}", tool="gpg")


def check_provenance(check_id, gh, a, plan, path, digest):
    """Verifies every signature that is published. Not having one is fine for upstream files,
    but not for our own builds."""
    if a["source"] == "gap-build":
        run("gh", "attestation", "verify", path, "--repo", REPO, "--signer-workflow", f"{REPO}/.github/workflows/build.yml")
        return result(check_id, "pass", "attested by this registry's build.yml", tool="gh attestation verify")

    if a["source"] == "vendor":
        return vendor_provenance(check_id, gh, a, plan, path, digest)

    package, verified, unknown = plan["package"], [], []
    attested = verify_attestation(gh, package, plan["tag"], path, digest)
    if attested == "build":
        verified.append("GitHub attestation")

    signed = [(a["name"], path)]
    if a["checksum_url"]:
        checksum_file = path.with_name("checksums")
        checksum_file.write_bytes(fetch_small(a["checksum_url"]))
        signed.append((a["checksum_name"], checksum_file))
    identity = [
        "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
        "--certificate-identity-regexp", f"^https://github\\.com/{re.escape(package)}/\\.github/workflows/",
    ]  # fmt: skip
    urls = plan["signatures"]

    def get(name):
        file = path.with_name(f"signature{len(list(path.parent.glob('signature*')))}")
        file.write_bytes(fetch_small(urls[name]))
        return file

    for name, file in signed:
        for suffix in (".sigstore.json", ".sigstore", ".bundle", ".cosign.bundle"):
            if name + suffix in urls:
                bundle = get(name + suffix)
                if keyless(bundle):
                    run("cosign", "verify-blob", "--bundle", bundle, *identity, file)
                    verified.append(f"cosign bundle {name + suffix}")
                else:
                    unknown.append(name + suffix)
        certificate = next((name + s for s in (".pem", ".crt", ".cert") if name + s in urls), None)
        if name + ".sig" in urls and certificate:
            run("cosign", "verify-blob", "--signature", get(name + ".sig"), "--certificate", get(certificate), *identity, file)
            verified.append(f"cosign signature {name}.sig")
        else:
            unknown += [name + s for s in (".sig",) if name + s in urls]
        unknown += [name + s for s in (".asc", ".minisig") if name + s in urls]
    provenance = [n for n in urls if n.endswith(".intoto.jsonl")]
    own = [n for n in provenance if n == a["name"] + ".intoto.jsonl"]
    for name in own or provenance[:1]:
        run(
            "slsa-verifier", "verify-artifact", path, "--provenance-path", get(name),
            "--source-uri", f"github.com/{package}", "--source-tag", plan["tag"],
        )  # fmt: skip
        verified.append(f"SLSA provenance {name}")

    findings = [finding(n, "signed with a key this registry doesn't know, not verified") for n in unknown]
    if verified:
        return result(check_id, "pass", "verified: " + ", ".join(verified), findings)
    if unknown:
        return result(check_id, "warn", "signed, but not in a way that can be verified here", findings)
    if attested == "release":
        return result(check_id, "warn", RELEASE_ONLY, tool="gh release verify-asset")
    return result(check_id, "warn", "upstream publishes no attestation or signature")


# Split, so that this file isn't detected itself.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
YARA_PROBE = "reel-registry-" + "yara-probe"


def clamscan(folder):
    out = run(
        "clamscan", "--recursive", "--infected", "--no-summary", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
        "--max-filesize=2000M", "--max-scansize=2000M", "--max-files=0", "--max-recursion=30", "--max-scantime=0",
        "--alert-exceeds-max=yes", folder, ok=(0, 1), timeout=3000,
    )  # fmt: skip
    hits = re.findall(r"^(.*): (.+) FOUND$", out.stdout, re.M)
    if out.returncode == 1 and not hits:
        raise ScanError("clamscan reports a match but doesn't name it")
    return hits


def run_clamav(trees, probe):
    """Scans every tree in one go, because loading the signatures takes most of the time."""
    version = run("clamscan", "--version").stdout.strip()
    probe.mkdir()
    (probe / "eicar.com").write_text(EICAR)
    if not clamscan(probe):
        raise ScanError("ClamAV doesn't detect the EICAR test file, so its result means nothing")
    return version, {platform: clamscan(folder) for platform, folder in trees.items()}


def check_clamav(check_id, scan, platform, folder):
    version, hits = scan
    findings = [finding(name, pathlib.Path(path).relative_to(folder)) for path, name in hits[platform]]
    if findings:
        return result(check_id, "fail", f"ClamAV found {findings[0]['id']}", findings, version)
    return result(check_id, "pass", "nothing found", tool=version)


def yara(rules, target):
    recursive = ["--recursive"] if target.is_dir() else []
    out = run("yr", "scan", "--compiled-rules", "--output-format", "ndjson", *recursive, rules, target)
    if "error" in out.stderr.lower():
        raise ScanError(f"yr: {out.stderr.strip()[-250:]}")
    return [
        (line["path"], rule["identifier"])
        for line in map(json.loads, out.stdout.splitlines())
        for rule in line.get("rules", [])
    ]


def yara_ignored():
    lines = (ROOT / "policy/yara-ignore.txt").read_text().splitlines()
    return {line.split("#")[0].strip() for line in lines} - {""}


def prepare_yara(folder):
    """Compiles the rules plus one that must match a probe file."""
    folder.mkdir()
    (folder / "probe.yar").write_text(f'rule reel_probe {{ strings: $a = "{YARA_PROBE}" condition: $a }}')
    (folder / "probe.txt").write_text(YARA_PROBE)
    rules = folder / "rules.yarc"
    run("yr", "compile", "--disable-warnings", "--output", rules, os.environ["YARA_RULES"], folder / "probe.yar")
    if "reel_probe" not in {name for _, name in yara(rules, folder / "probe.txt")}:
        raise ScanError("YARA doesn't match its probe file, so its result means nothing")
    return rules


def check_yara(check_id, rules, folder):
    ignored = yara_ignored()
    hits = yara(rules, folder)
    findings = [finding(name, pathlib.Path(path).relative_to(folder)) for path, name in hits if name not in ignored]
    tool = f"YARA Forge core {os.environ.get('YARA_RULES_VERSION', '')}".strip()
    if findings:
        return result(check_id, "fail", f"YARA rule {findings[0]['id']} matches", findings, tool)
    skipped = sorted({name for _, name in hits} & ignored)
    return result(check_id, "pass", "no rule matches" + (f", ignored: {', '.join(skipped)}" if skipped else ""), tool=tool)


def render_desktop(text, exec_path):
    """The .desktop file as reel will write it: Exec and TryExec get the absolute path."""
    if not exec_path:
        return text

    def replace(match):
        program = re.match(r'"(?:[^"\\]|\\.)*"|\S+', match[2])
        return match[1] + exec_path + (match[2][program.end() :] if program else "")

    return re.sub(r"^((?:Try)?Exec\s*=\s*)(.*)$", replace, text, flags=re.M)


def read_sidecar(package):
    """reel.toml, or None for a command-line program such as reel itself."""
    path = ROOT / "pkgs" / package / "reel.toml"
    return tomllib.loads(path.read_text()) if path.exists() else None


def ubuntu_of(sidecar):
    """The Ubuntu version of the smoke test."""
    return ((sidecar or {}).get("scan") or {}).get("ubuntu", UBUNTU)


def version_args(sidecar):
    """What the smoke test starts the program with. Without any, it doesn't start it."""
    if sidecar is None:
        return ["--version"]
    return (sidecar.get("scan") or {}).get("version_args", [])


def check_files(check_id, plan, a, tree, folder):
    """The program, and every file reel.toml points at, are in the archive."""
    goos, goarch = a["platform"].split("/")
    for relative in programs(plan, a):
        inside(tree, relative)
    package_dir = ROOT / "pkgs" / plan["package"]
    sidecar = read_sidecar(plan["package"])
    if sidecar is None:
        return result(check_id, "pass", "the program is in the archive, and there is no reel.toml")
    values = {
        "version": plan["version"],
        "arch": {"amd64": "x86_64", "arm64": "aarch64"}[goarch],
        "install_dir": "/opt/reel/app",
    }

    def fill(text):
        return re.sub(r"\{(version|arch|install_dir)\}", lambda m: values[m[1]], text)

    if goos == "darwin":
        if "macos" not in sidecar:
            return result(check_id, "warn", "reel.toml has no [macos] section")
        app = fill(sidecar["macos"]["app"])
        inside(tree, app + "/Contents/Info.plist")
        if "command" in sidecar["macos"] and a["files"] != [app]:
            raise ScanError("with [macos.command] in reel.toml, src in the recipe must be the .app")
        return result(check_id, "pass", "the program and the .app are in the archive")

    linux = sidecar.get("linux") or {}
    for icon in linux.get("icons", []):
        if "src" in icon:
            inside(tree, fill(icon["src"]))
    if "icon_tree" in linux:
        inside(tree, fill(linux["icon_tree"]), "dir")
    desktop = linux.get("desktop")
    if not desktop:
        return result(check_id, "warn", "reel.toml has no [linux.desktop] section")
    if "registry_file" in desktop:
        text = inside(package_dir, desktop["registry_file"]).read_text()
    else:
        text = inside(tree, fill(desktop.get("file") or desktop["template"])).read_text()
    for key, value in desktop.get("substitute", {}).items():
        text = text.replace(f"@{key}@", fill(value))
    if left := re.findall(r"@[A-Z][A-Z0-9_]*@", text):
        raise ScanError(f"the .desktop template still holds {left[0]}")
    program = fill(desktop["exec"]) if "exec" in desktop else None
    if program:
        inside(tree, program.removeprefix(values["install_dir"] + "/"))
    path = folder / f"{sidecar['app_id']}.desktop"
    path.write_text(render_desktop(text, program))
    run("desktop-file-validate", path)
    return result(check_id, "pass", "the program, the .desktop file and the icons are valid", tool="desktop-file-validate")


def scan_static(plan, gh, work, inject_eicar=False):
    results, trees, folders, digests = [], {}, {}, {}
    for i, a in enumerate(plan["archives"]):
        platform, folder = a["platform"], work / str(i)
        print(f"{platform}: {a['name']}", flush=True)
        try:
            path, digests[platform] = fetch_archive(a, folder)
        except Exception as e:  # noqa: BLE001: fail closed, the other checks count as not run
            results.append(result(f"checksum:{platform}", "fail", e))
            continue
        results.append(attempt(f"checksum:{platform}", check_checksum, a, digests[platform]))
        results.append(attempt(f"provenance:{platform}", check_provenance, gh, a, plan, path, digests[platform]))
        try:
            tree = unpack(plan, a, path, folder / "tree")
        except Exception as e:  # noqa: BLE001
            results.append(result(f"files:{platform}", "fail", f"unpacking failed: {e}"))
            continue
        if inject_eicar:
            (tree / "eicar.com").write_text(EICAR)
        trees[platform], folders[platform] = tree, folder
        results.append(attempt(f"files:{platform}", check_files, plan, a, tree, folder))

    try:
        clamav = run_clamav(trees, work / "clamav")
    except Exception as e:  # noqa: BLE001
        clamav = e
    try:
        yara_rules = prepare_yara(work / "yara")
    except Exception as e:  # noqa: BLE001
        yara_rules = e

    def or_raise(prepared, function):
        def check(check_id, *args):
            if isinstance(prepared, Exception):
                raise prepared
            return function(check_id, prepared, *args)

        return check

    for platform, tree in trees.items():
        results.append(attempt(f"clamav:{platform}", or_raise(clamav, check_clamav), platform, tree))
        results.append(attempt(f"yara:{platform}", or_raise(yara_rules, check_yara), tree))
    return results, digests


# --- VirusTotal -----------------------------------------------------------------------


class VirusTotal:
    API = "https://www.virustotal.com/api/v3"
    PAUSE = 15.5  # the public API allows 4 requests a minute
    DEADLINE = 75 * 60

    def __init__(self, key, sleep=time.sleep):
        self.key, self.sleep, self.last, self.start = key, sleep, None, time.monotonic()

    def _curl(self, args, big):
        # The key goes through stdin, so it doesn't show up in the process list.
        command = ["curl", "-sS", "--proto", "=https", "--max-time", "1800" if big else "60", "-H", "@-", "-w", "\n%{http_code}", *args]
        out = subprocess.run(command, input=f"x-apikey: {self.key}\n", capture_output=True, text=True, errors="replace")
        if out.returncode:
            return 0, out.stderr.strip()
        body, _, status = out.stdout.rpartition("\n")
        return int(status), body

    def call(self, *args, big=False):
        """(status, reply). Waits for its turn, and again when VirusTotal says to slow down."""
        for _ in range(8):
            if time.monotonic() - self.start > self.DEADLINE:
                break
            if self.last is not None:
                self.sleep(max(0, self.PAUSE - (time.monotonic() - self.last)))
            self.last = time.monotonic()
            status, body = self._curl(list(args), big)
            if status in (0, 429) or status >= 500:
                self.sleep(60)
                continue
            try:
                return status, json.loads(body)
            except ValueError:
                raise ScanError(f"VirusTotal answered HTTP {status} without JSON") from None
        raise ScanError("VirusTotal is rate limited or unavailable, run the scan again later")

    def ok(self, *args, **kwargs):
        status, reply = self.call(*args, **kwargs)
        if status != 200:
            raise ScanError(f"VirusTotal answered HTTP {status}: {(reply.get('error') or {}).get('message', '')}")
        return reply["data"]

    def upload(self, path):
        url = f"{self.API}/files"
        if path.stat().st_size > 32 * 1024**2:
            url = self.ok(f"{self.API}/files/upload_url")
            if not re.match(r"^https://([a-z0-9-]+\.)*virustotal\.com/", url):
                raise ScanError("VirusTotal gave an unexpected upload address")
        # path is a name we chose, never upstream's.
        return self.ok("-F", f"file=@{path};filename=sample", url, big=True)["id"]

    def found(self, url):
        """Like ok(), for something VirusTotal just created. It answers 404 for a while."""
        for _ in range(20):
            status, reply = self.call(url)
            if status != 404:
                break
            self.sleep(30)
        if status != 200:
            raise ScanError(f"VirusTotal answered HTTP {status}: {(reply.get('error') or {}).get('message', '')}")
        return reply["data"]

    def wait(self, analysis):
        while True:
            state = self.found(f"{self.API}/analyses/{urllib.parse.quote(analysis, safe='')}")["attributes"]["status"]
            if state == "completed":
                return
            if time.monotonic() - self.start > self.DEADLINE:
                raise ScanError("VirusTotal didn't finish the analysis in time")
            self.sleep(30)

    def stats(self, path, digest):
        """The engines' verdicts. Uploads the file when VirusTotal doesn't know it."""
        url = f"{self.API}/files/{digest}"
        status, reply = self.call(url)
        if status == 404:
            print(f"  unknown to VirusTotal, uploading {path.stat().st_size} bytes", flush=True)
            self.wait(self.upload(path))
            attributes = self.found(url)["attributes"]
        elif status == 200:
            attributes = reply["data"]["attributes"]
            if not sum((attributes.get("last_analysis_stats") or {}).values()):
                self.wait(self.ok("-X", "POST", f"{url}/analyse")["id"])
                attributes = self.ok(url)["attributes"]
        else:
            raise ScanError(f"VirusTotal answered HTTP {status}")
        return attributes["last_analysis_stats"], attributes.get("last_analysis_results") or {}


def check_virustotal(check_id, vt, files):
    """files: [(label, path, sha256)]. Any engine that says malicious blocks."""
    if vt is None:
        raise ScanError("the secret VIRUSTOTAL_API_KEY is not set")
    findings, suspicious, counts = [], 0, []
    for label, path, digest in files:
        stats, engines = vt.stats(path, digest)
        judged = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
        if not judged:
            raise ScanError(f"no VirusTotal engine could scan {label}")
        counts.append(judged)
        suspicious += stats.get("suspicious", 0)
        if bad := stats.get("malicious", 0):
            names = [f"{n}: {e.get('result')}" for n, e in engines.items() if e.get("category") == "malicious"]
            link = f"https://www.virustotal.com/gui/file/{digest}"
            findings.append(finding(label, f"{', '.join(names)[:180]} {link}", engines=bad))
    if findings:
        worst = max(f["engines"] for f in findings)
        return result(check_id, "fail", f"{worst} engine(s) call it malicious", findings, "VirusTotal")
    if suspicious:
        return result(check_id, "warn", f"{suspicious} engine(s) call it suspicious", tool="VirusTotal")
    return result(check_id, "pass", f"no detections by {min(counts)}+ engines, {len(files)} file(s)", tool="VirusTotal")


def split(tree, folder, limit=VT_LIMIT):
    """The files of an archive that is too big for VirusTotal, as several zips. The same files
    always give the same zips, so that VirusTotal knows them when a scan runs again."""
    groups, room = [], 0
    for path in sorted(p for p in tree.rglob("*") if p.is_file() and not p.is_symlink()):
        size = path.stat().st_size
        if size > room:
            groups.append([])
            room = limit
        groups[-1].append(path)
        room -= size
    parts = []
    for n, group in enumerate(groups):
        part = folder / f"part{n}"
        with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
            for path in group:
                info = zipfile.ZipInfo(path.relative_to(tree).as_posix())
                info.compress_type = zipfile.ZIP_DEFLATED
                with open(path, "rb") as source, z.open(info, "w", force_zip64=True) as target:
                    shutil.copyfileobj(source, target, 1024**2)
        if part.stat().st_size > limit:
            raise ScanError(f"{group[0].name} is too big for VirusTotal")
        parts.append(part)
    return parts


def scan_virustotal(plan, vt, work):
    results = []
    for i, a in enumerate(plan["archives"]):
        check_id = f"virustotal:{a['platform']}"
        print(f"{a['platform']}: {a['name']}", flush=True)

        def check(check_id, a=a, folder=work / str(i)):
            path, digest = fetch_archive(a, folder)
            tree = unpack(plan, a, path, folder / "tree")
            files = [(a["name"], path, digest)]
            if path.stat().st_size > VT_LIMIT:
                parts = split(tree, folder)
                files = [(f"{a['name']}, files {n} of {len(parts)}", p, sha256_file(p)) for n, p in enumerate(parts, 1)]
            inner = appimage_programs(tree) if (tree / APPIMAGE).is_dir() else programs(plan, a)
            for n, relative in enumerate(inner):
                program = folder / f"program{n}"
                shutil.copyfile(inside(tree, relative), program)
                files.append((relative, program, sha256_file(program)))
            return check_virustotal(check_id, vt, files)

        results.append(attempt(check_id, check))
        shutil.rmtree(work / str(i), ignore_errors=True)
    return results


# --- the source, only warns -----------------------------------------------------------


def checkout_source(plan, folder):
    """The candidate's commit. The tag may have moved since, so it isn't looked at."""
    folder.mkdir()
    quiet = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
    git = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-C", folder]
    run("git", "init", "-q", folder, env=quiet)
    run(*git, "fetch", "-q", "--depth=1", f"https://github.com/{plan['package']}.git", plan["commit"], env=quiet)
    run(*git, "checkout", "-q", "--detach", plan["commit"], env=quiet)


def level(score):
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "unknown"
    return next(name for limit, name in ((9, "critical"), (7, "high"), (4, "medium"), (0, "low")) if score >= limit)


LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}


def advisory_result(check_id, findings, tool, checked):
    findings.sort(key=lambda f: (LEVELS[f["severity"]], f["id"]))
    if not findings:
        return result(check_id, "pass", f"no known vulnerabilities in {checked}", tool=tool)
    serious = sum(f["severity"] in ("critical", "high") for f in findings)
    unrated = sum(f["severity"] == "unknown" for f in findings)
    summary = f"{len(findings)} advisories in {checked}: {serious} critical or high, {unrated} without a severity"
    return result(check_id, "warn", summary, findings, tool)


def check_osv(check_id, locks):
    if not locks:
        return result(check_id, "warn", "the source has no lockfile this scan knows")
    args = [arg for lock in locks for arg in ("--lockfile", lock)]
    # 0: nothing found, 1: vulnerabilities found.
    report = json.loads(run("osv-scanner", "scan", "source", "--format", "json", *args, ok=(0, 1), cwd=locks[0].parent).stdout)
    findings = []
    for source in report.get("results") or []:
        for package in source["packages"]:
            fixed = {
                event["fixed"]
                for v in package.get("vulnerabilities") or []
                for affected in v.get("affected") or []
                for r in affected.get("ranges") or []
                for event in r.get("events") or []
                if "fixed" in event
            }
            p = package["package"]
            for group in package.get("groups") or []:
                fix = "a fix exists" if fixed else "no fix"
                message = f"{p['name']} {p['version']}, {fix}: https://osv.dev/{group['ids'][0]}"
                findings.append(finding(group["ids"][0], message, level(group.get("max_severity"))))
    return advisory_result(check_id, findings, "osv-scanner", ", ".join(lock.name for lock in locks))


def check_cargo_audit(check_id, locks):
    lock = next((lock for lock in locks if lock.name == "Cargo.lock"), None)
    if lock is None:
        return result(check_id, "warn", "the source has no Cargo.lock")
    report = json.loads(run("cargo-audit", "audit", "--json", "--file", lock, ok=(0, 1), cwd=lock.parent).stdout)
    findings = []
    for v in report["vulnerabilities"]["list"]:
        advisory, patched = v["advisory"], (v.get("versions") or {}).get("patched")
        fix = f"fixed in {', '.join(patched)}" if patched else "no fix"
        message = f"{v['package']['name']} {v['package']['version']}, {fix}: {advisory['title']}"
        findings.append(finding(advisory["id"], message, "unknown"))
    for kind, entries in (report.get("warnings") or {}).items():
        for v in entries:
            id = (v.get("advisory") or {}).get("id", kind)
            findings.append(finding(id, f"{v['package']['name']} {v['package']['version']} is {kind}", "unknown"))
    return advisory_result(check_id, findings, "cargo-audit", "Cargo.lock")


def check_scorecard(check_id, plan):
    report = json.loads(
        run("scorecard", f"--repo=github.com/{plan['package']}", "--format=json", timeout=900).stdout
    )
    low = [
        finding(c["name"], f"{c['score']}/10: {c['reason']}")
        for c in report.get("checks") or []
        if 0 <= c.get("score", -1) < 5
    ]
    return result(check_id, "warn" if low else "pass", f"score {report['score']} of 10", low, "OpenSSF Scorecard")


def scan_source(plan, work):
    if any(a["source"] == "vendor" for a in plan["archives"]):
        source = vendor.read_vendor(ROOT / "pkgs" / plan["package"])
        if not (source and source.github):
            return [result(i, "warn", CLOSED_SOURCE) for i in ADVISORY]
        repo = source.github["repo"]
        unchecked = [result(i, "warn", f"not checked for {repo}") for i in ADVISORY if i != "scorecard"]
        return [*unchecked, attempt("scorecard", check_scorecard, {"package": repo})]
    results = []
    locks = []
    try:
        source, folder = work / "source", work / "locks"
        checkout_source(plan, source)
        # Away from the source, so that upstream's own scanner settings can't hide anything.
        folder.mkdir()
        for name in LOCKFILES:
            if (source / name).is_file() and not (source / name).is_symlink():
                locks.append(pathlib.Path(shutil.copyfile(source / name, folder / name)))
        results.append(attempt("osv", check_osv, locks))
        results.append(attempt("cargo-audit", check_cargo_audit, locks))
    except Exception as e:  # noqa: BLE001: these checks only warn
        results += [result(i, "warn", f"could not fetch the source: {e}") for i in ("osv", "cargo-audit")]
    results.append(attempt("scorecard", check_scorecard, plan))
    return results


# --- the smoke test and the record ----------------------------------------------------


def smoke_legs(plan):
    legs = []
    for a in plan["archives"]:
        for runner, container in SMOKE[a["platform"]]:
            container = container.format(ubuntu=plan.get("ubuntu", UBUNTU))
            system = container or runner
            legs.append({"platform": a["platform"], "runner": runner, "container": container, "system": system})
    return legs


def smoke_id(leg):
    return f"smoke:{leg['platform']}:{leg['system']}"


def smoke_results(plan, jobs):
    """From the outcome of the jobs, which the app they run can't forge into a pass for
    another job."""
    outcome = {j["name"]: j for j in jobs}
    results = []
    for leg in smoke_legs(plan):
        job = outcome.get(f"smoke {leg['platform']} {leg['system']}")
        if job is None or job["conclusion"] == "skipped":
            results.append(result(smoke_id(leg), "fail", f"{DID_NOT_RUN}, because an earlier check failed"))
        elif job["conclusion"] == "success":
            results.append(result(smoke_id(leg), "pass", "installs with mise, and the start check passed"))
        elif job["conclusion"] == "cancelled" and not job.get("runner_name"):
            results.append(result(smoke_id(leg), "fail", f"{NO_RUNNER}: {job['html_url']}"))
        else:
            results.append(result(smoke_id(leg), "fail", f"{job['conclusion']}: {job['html_url']}"))
    return results


def make_record(plan, checks, digests, run_info, now):
    expected = expected_checks(plan)
    ran = {c["id"] for c in checks}
    checks = checks + [result(i, "fail" if is_blocking(i) else "warn", DID_NOT_RUN) for i in expected if i not in ran]
    checks.sort(key=lambda c: expected.index(c["id"]) if c["id"] in expected else len(expected))
    verdict, _ = verdict_of(checks, expected)
    return {
        "schema": 1,
        "package": plan["package"],
        "alias": plan["alias"],
        "version": plan["version"],
        "tag": plan["tag"],
        **({"vars": plan["vars"]} if plan["vars"] else {}),
        "verdict": verdict,
        "commit": plan["commit"],
        "scanned_at": now,
        "run": {**run_info, "candidate_sha256": plan["candidate_sha256"]},
        "archives": [
            {
                "platform": a["platform"],
                "name": a["name"],
                "url": a["url"],
                "sha256": digests.get(a["platform"]),
                "source": a["source"],
            }
            for a in plan["archives"]
        ],
        "checks": checks,
    }


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --- commands -------------------------------------------------------------------------


def output(**values):
    """Job outputs. json.dumps never contains a raw newline, so one can't smuggle in another."""
    with open(os.environ.get("GITHUB_OUTPUT", "/dev/stdout"), "a") as f:
        for name, value in values.items():
            f.write(f"{name}={value if isinstance(value, str) else json.dumps(value)}\n")


def show(results):
    marks = {"pass": "ok  ", "warn": "warn", "fail": "FAIL"}
    for r in results:
        print(f"{marks[r['status']]} {r['id']}: {r['summary']}")
        for f in r["findings"]:
            print(f"       {f.get('severity', '')} {f['id']}: {f['message']}")


def command_prepare(path, registry_dir):
    candidate, pkg, digest = load_candidate(path)
    plan = make_plan(candidate, pkg, digest)
    results = []
    if plan["gap_tag"]:
        gh = watch.GitHub(os.environ["GITHUB_TOKEN"])
        has_build = (ROOT / ".github/workflows/build.yml").is_file()

        def check(check_id):
            digests = wait_for_gap(gh, plan, os.environ["GITHUB_SHA"], has_build)
            for a in plan["archives"]:
                a["sha256"] = digests.get(a["platform"], a["sha256"])
            return result(check_id, "pass", f"{plan['gap_tag']} was built from {plan['commit']}")

        results.append(attempt("gap-build", check))
        if results[0]["status"] == "fail":
            for a in plan["archives"]:
                if a["source"] == "gap-build":
                    a["error"] = "there is no gap build for this commit"
    show(results)

    # The registry as it will be after the approval, for the smoke test.
    recipe = ROOT / "pkgs" / plan["package"] / "registry.yaml"
    recipe.write_text(allowlist.add(recipe.read_text(), plan["tag"], plan["vars"]))
    run("argd", "generate-registry", cwd=ROOT)
    pathlib.Path(registry_dir).mkdir(parents=True)
    shutil.copyfile(ROOT / "registry.yaml", pathlib.Path(registry_dir) / "registry.yaml")
    args = " ".join(version_args(read_sidecar(plan["package"])))
    source = vendor.read_vendor(recipe.parent)
    command = command_of(plan["package"]) or {}
    output(
        plan=plan, results=results, smoke=smoke_legs(plan), version_args=args, program=plan["archives"][0]["program"],
        deb_program=(deb_of(plan["package"]) or {}).get("program", ""),
        command_file=command.get("file", ""), command_program=command.get("program", ""),
        apple_team=source.team_id if source else "",
    )  # fmt: skip


def with_work(function, *args, **kwargs):
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as folder:
        return function(*args, pathlib.Path(folder), **kwargs)


def passed(results):
    return all(r["status"] != "fail" for r in results)


def command_static():
    plan = json.loads(os.environ["PLAN"])
    gh = watch.GitHub(os.environ["GITHUB_TOKEN"])
    results, digests = with_work(scan_static, plan, gh, inject_eicar=os.environ.get("INJECT_EICAR") == "true")
    show(results)
    output(results=results, digests=digests, ok=passed(results))


def command_virustotal():
    plan = json.loads(os.environ["PLAN"])
    key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    results = with_work(scan_virustotal, plan, VirusTotal(key) if key else None)
    show(results)
    # The smoke test also runs when a maintainer may still accept the detections.
    output(results=results, ok=all(r["status"] != "fail" or acceptable(r) for r in results))


def command_source():
    results = with_work(scan_source, json.loads(os.environ["PLAN"]))
    show(results)
    output(results=results)


def command_record(path):
    plan = json.loads(os.environ["PLAN"])
    checks = []
    for name in ("PREPARE", "STATIC", "VIRUSTOTAL", "SOURCE"):
        checks += json.loads(os.environ.get(name) or "[]")
    run_id, run_attempt = int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"])
    gh = watch.GitHub(os.environ["GITHUB_TOKEN"])
    jobs = gh.get(f"/repos/{REPO}/actions/runs/{run_id}/attempts/{run_attempt}/jobs?per_page=100")["jobs"]
    checks += smoke_results(plan, jobs)
    info = {
        "id": run_id,
        "attempt": run_attempt,
        "url": f"https://github.com/{REPO}/actions/runs/{run_id}",
        "head_sha": os.environ["GITHUB_SHA"],
    }
    record = make_record(plan, checks, json.loads(os.environ.get("DIGESTS") or "{}"), info, utc_now())
    pathlib.Path(path).write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
    show(record["checks"])
    print(f"verdict: {record['verdict']}")
    output(verdict=record["verdict"])


COMMANDS = {
    "prepare": command_prepare,
    "static": command_static,
    "virustotal": command_virustotal,
    "source": command_source,
    "record": command_record,
}


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    try:
        COMMANDS[sys.argv[1]](*sys.argv[2:])
    except (ScanError, allowlist.AllowListError) as e:
        sys.exit(f"::error::{clean(e)}")
