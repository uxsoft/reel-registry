#!/usr/bin/env python3
"""Opens one version-bump PR per app when upstream releases a version the allow-list
doesn't approve yet, and starts the checks on it. Run by .github/workflows/watch.yml.

It walks pkgs/**/registry.yaml, so adding a recipe is enough to have it watched. For an app
that isn't on GitHub, vendor.py first makes a release out of the vendor's version. This never
edits a recipe: the PR only adds candidates/<owner>/<repo>/<version>.json (see
schema/candidate.schema.json).

Needs yq (mikefarah) on PATH. Environment:
  GITHUB_TOKEN        token for the API
  GITHUB_REPOSITORY   this registry (default uxsoft/reel-registry)
  WATCH_PACKAGE       only this <owner>/<repo>
  WATCH_DRY_RUN       "true": report what would happen, change nothing
  WATCH_CACHE         file that keeps upstream responses between runs
"""

import base64
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
LABEL = "version-bump"
# On PRs this script closed. A closed PR without it was rejected by a maintainer.
SUPERSEDED = "superseded"
LEFT_OPEN = "<!-- reel-watch:left-open -->"
# Marks commits made by this script. A branch whose head lacks it was changed by someone
# else (approve.yml, a maintainer) and is left alone.
COMMIT_TRAILER = "Reel-Watch: candidate"
TARGETS = ("linux/amd64", "linux/arm64", "darwin/arm64")
# Stop while there is still room for other workflows that share the token's limit.
RATE_LIMIT_RESERVE = 50
MAX_WAIT_SECONDS = 60

# The forms policy/reel/allowlist.rego enforces: the approved upstream tags, one by one, and
# the version_overrides entry that explains a yank.
# The list is empty once every approved version was yanked.
APPROVED = re.compile(r'^Version in \[(?:"[^"]+"(?:, "[^"]+")*)?\]\Z')
APPROVED_ENTRY = re.compile(r'^Version in \["[^"]+"(?:, "[^"]+")*\]\Z')
YANKED = re.compile(r'^Version == "[^"]+"\Z')
QUOTED = re.compile(r'"([^"]+)"')
SEMVER = re.compile(
    r"^v?((0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)\Z",
    re.ASCII,
)
# Bambu Studio's versions, such as 02.09.02.65.
FOUR_PARTS = re.compile(r"^v?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\Z", re.ASCII)
NAME = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9._-]+\Z", re.ASCII)
SHA = re.compile(r"^[0-9a-f]{40,64}\Z")


class WatchError(Exception):
    """A problem with one app. The others still run."""


class RateLimited(Exception):
    """Stop now, the next scheduled run continues."""


# --- versions and recipes -------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Version:
    text: str  # without the v
    key: tuple
    prerelease: bool


def parse_version(tag, prefix=""):
    """The version of a tag, or None when it is neither semver nor four numbers."""
    if len(tag) > 100 or not tag.startswith(prefix):
        return None
    if m := FOUR_PARTS.match(tag[len(prefix):]):
        return Version(m[1], (*map(int, m[1].split(".")), (1,)), False)
    m = SEMVER.match(tag[len(prefix):])
    if not m:
        return None
    text, major, minor, patch, pre = m.groups()
    # Semver precedence: a pre-release sorts before its release, and numeric identifiers
    # sort before alphanumeric ones.
    pre_key = (1,)
    if pre is not None:
        pre_key = (0, tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split(".")))
    return Version(text, (int(major), int(minor), int(patch), 0, pre_key), pre is not None)


@dataclasses.dataclass
class Recipe:
    package: str
    repo: str  # where the releases are, the same as package unless it comes from vendor.py
    alias: str
    approved: Version | None  # the newest one, None when every version was yanked
    yanked: set  # tags
    prefix: str
    prerelease: bool
    gap_platforms: list


def load_yaml(path):
    out = subprocess.run(["yq", "-o=json", ".", str(path)], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)


def supported_targets(pkg):
    envs = set(pkg.get("supported_envs") or ["all"])
    return [t for t in TARGETS if {t, *t.split("/"), "all"} & envs]


def override_for(pkg, target):
    """The recipe's override for a target. aqua applies the first one that matches."""
    goos, goarch = target.split("/")
    return next(
        (
            o
            for o in pkg.get("overrides") or []
            if o.get("goos", goos) == goos
            and o.get("goarch", goarch) == goarch
            and (not o.get("envs") or {target, goos, goarch, "all"} & set(o["envs"]))
        ),
        {},
    )


def gap_platforms(pkg, registry_repo):
    """Platforms whose file comes from this registry's own releases (gap builds)."""
    ours = f"https://github.com/{registry_repo}/releases/download/"
    gaps = []
    for target in supported_targets(pkg):
        override = override_for(pkg, target)
        kind = override.get("type", pkg.get("type"))
        url = override.get("url", pkg.get("url", ""))
        if kind == "http" and url.startswith(ours):
            gaps.append(target)
    return gaps


def parse_recipe(pkg, sidecar, registry_repo):
    owner, repo = str(pkg.get("repo_owner", "")), str(pkg.get("repo_name", ""))
    if not NAME.match(owner) or not NAME.match(repo):
        raise WatchError(f"invalid repo_owner/repo_name {owner!r}/{repo!r}")
    for key in ("version_filter", "version_source"):
        if pkg.get(key):
            raise WatchError(f"{key} is not supported by the watcher")
    package = pkg.get("name") or f"{owner}/{repo}"
    if package != f"{owner}/{repo}" and f"{owner}/{repo}" != registry_repo:
        raise WatchError(f"name {package!r} must be the upstream repo, or the releases must be in {registry_repo}")
    if package.count("/") != 1 or not all(NAME.match(part) for part in package.split("/")):
        raise WatchError(f"invalid name {package!r}")
    prefix = pkg.get("version_prefix") or ""
    constraint = pkg.get("version_constraint", "")
    if not APPROVED.match(constraint):
        raise WatchError(f"version_constraint {constraint!r} is not in the allow-list form")
    overrides = [o.get("version_constraint", "") for o in pkg.get("version_overrides") or []]
    constraints = [constraint, *(c for c in overrides if APPROVED_ENTRY.match(c))]
    approved = {tag: parse_version(tag, prefix) for c in constraints for tag in QUOTED.findall(c)}
    if None in approved.values():
        raise WatchError(f"the allow-list holds a tag that isn't a version: {', '.join(t for t, v in approved.items() if v is None)}")
    yanked = {QUOTED.findall(c)[0] for c in overrides if YANKED.match(c)}
    if not approved and not yanked:
        raise WatchError("version_constraint is empty, but no version is yanked")
    aliases = pkg.get("aliases") or []
    return Recipe(
        package=package,
        repo=f"{owner}/{repo}",
        alias=aliases[0]["name"] if aliases else repo,
        approved=max(approved.values(), key=lambda v: v.key, default=None),
        yanked=yanked,
        prefix=prefix,
        prerelease=sidecar.get("watch", {}).get("prerelease", False) is True,
        gap_platforms=gap_platforms(pkg, registry_repo),
    )


def candidate_releases(recipe, releases):
    """Usable releases newer than the approved version, oldest first, as
    (version, release, is_prerelease). Any release will do when nothing is approved."""
    found = []
    for release in releases:
        version = parse_version(release["tag_name"], recipe.prefix)
        if release["draft"] or version is None:
            continue
        if recipe.approved and version.key <= recipe.approved.key:
            continue
        if release["tag_name"] in recipe.yanked:
            continue
        found.append((version, release, release["prerelease"] or version.prerelease))
    return sorted(found, key=lambda f: f[0].key)


def build_candidate(recipe, newer, chosen, commit, vendor=None):
    """The candidate metadata for the chosen entry of newer. vendor is what vendor.py wrote
    into the release: the files and the values for the recipe's variables."""
    version, release, prerelease = chosen
    tag = release["tag_name"]
    candidate = {
        "schema": 1,
        "package": recipe.package,
        "alias": recipe.alias,
        "old_version": recipe.approved and recipe.approved.text,
        "new_version": version.text,
        "tag": tag,
        "commit": commit,
        "prerelease": prerelease,
        "release_url": f"https://github.com/{recipe.repo}/releases/tag/{urllib.parse.quote(tag, safe='')}",
        "published_at": release["published_at"],
        "gap_platforms": recipe.gap_platforms,
        # For information: approving new_version doesn't approve these.
        "skipped_versions": [r["tag_name"] for v, r, _ in newer if v.key < version.key],
        "assets": sorted(
            (
                {
                    "name": a["name"],
                    "size": a["size"],
                    "digest": a.get("digest"),
                    "url": a["browser_download_url"],
                }
                for a in release["assets"]
                if a.get("state", "uploaded") == "uploaded"
            ),
            key=lambda a: a["name"],
        ),
    }
    if vendor:
        candidate["vendor"] = {"vars": vendor["vars"], "files": vendor["files"]}
    return candidate


def render(candidate):
    return json.dumps(candidate, indent=2, ensure_ascii=False) + "\n"


# --- pull request text ----------------------------------------------------------------


def label_names(pr):
    return {label["name"] for label in pr.get("labels", [])}


def code(text):
    """Untrusted text as a Markdown code span that is safe inside a table."""
    clean = re.sub(r"[\x00-\x1f\x7f`]", "", str(text)).replace("|", "\\|")
    return f"`{clean}`" if clean.strip() else "-"


def title_of(c):
    return f"{c['alias']} {c['old_version'] or 'none'} → {c['new_version']}"


def marker_of(content):
    return f"<!-- reel-watch:{hashlib.sha256(content.encode()).hexdigest()} -->"


def body_of(c, path):
    vendor, tag = c.get("vendor"), f"[{c['tag']}]({c['release_url']})" + (" (pre-release)" if c["prerelease"] else "")
    if vendor:
        assets = [{"name": f["url"], "size": f["size"], "digest": f"sha256:{f['sha256']}"} for f in vendor["files"]]
        rows = [("Package", code(c["package"])), ("Checksums", tag)]
    else:
        assets = c["assets"]
        rows = [
            ("Package", f"[{c['package']}](https://github.com/{c['package']})"),
            ("Upstream tag", tag),
            ("Commit", f"[{c['commit']}](https://github.com/{c['package']}/commit/{c['commit']})"),
        ]
    rows += [
        ("Published", c["published_at"]),
        ("Gap builds", ", ".join(c["gap_platforms"]) or "none"),
        ("Skipped versions", ", ".join(code(v) for v in c["skipped_versions"][:50]) or "none"),
    ]
    lines = [
        f"Upstream released a version that the allow-list doesn't approve yet. This PR only adds `{path}`.",
        "It changes no version constraint. Approval adds the tag to the allow-list, once every check passes.",
        "",
        "| | |",
        "|---|---|",
        *(f"| {k} | {v} |" for k, v in rows),
        "",
        "### Files from the vendor" if vendor else "### Release assets",
        "",
        "| Asset | Size (bytes) | Digest |",
        "|---|---|---|",
        *(f"| {code(a['name'])} | {a['size']} | {code(a['digest'] or '')} |" for a in assets[:100]),
    ]
    if len(assets) > 100:
        lines += ["", f"…and {len(assets) - 100} more, listed in the file."]
    lines += ["", "Closing this PR rejects the version. The watcher won't propose it again and falls back to the next older one.", "", marker_of(render(c))]
    return "\n".join(lines)


# --- GitHub API -----------------------------------------------------------------------


def etag_for(headers, body):
    """The ETag GitHub gives this body for these request headers.

    GitHub hashes the Authorization header into the ETag, and GITHUB_TOKEN is new in every
    run, so an ETag saved by the previous run never matches. Working it out from the saved
    body does. The formula isn't documented. If it changes, GitHub answers 200 instead of
    304, which costs requests but is still correct, and the run logs a warning.
    """
    prefix = f"{headers['Accept']}:{headers.get('Authorization', '')}:"
    if "Authorization" not in headers:
        prefix = f"{headers['Accept']}:"
    return f'"{hashlib.sha256((prefix + body).encode()).hexdigest()}"'


class GitHub:
    def __init__(self, token, cache=None):
        self.token = token
        self.cache = cache or {}  # url -> response body as sent
        self.used = set()
        self.cache_changed = False
        self.stopped = False  # by the rate limit
        self.etag_mismatch = False
        self.stats = {"requests": 0, "not_modified": 0}
        self.remaining = None

    def _send(self, method, url, data, headers):
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=30) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def request(self, method, path, body=None, ok_missing=False, conditional=False):
        if self.remaining is not None and self.remaining < RATE_LIMIT_RESERVE:
            raise RateLimited(f"only {self.remaining} requests left in this window")
        url = API + path
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "reel-registry-watch",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        cached = self.cache.get(url) if conditional else None
        if cached is not None:
            headers["If-None-Match"] = etag_for(headers, cached)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"

        for attempt in range(3):
            self.stats["requests"] += 1
            try:
                status, reply, raw = self._send(method, url, data, headers)
            except OSError as e:
                # A write may have gone through, so only reads are repeated.
                if method == "GET" and attempt < 2:
                    time.sleep(2**attempt)
                    continue
                raise WatchError(f"{method} {path}: {e}") from e
            if reply.get("X-RateLimit-Remaining", "").isdigit():
                self.remaining = int(reply["X-RateLimit-Remaining"])
            if status in (403, 429):
                wait = self._rate_limit_wait(reply, raw)
                if wait is not None:
                    if wait > MAX_WAIT_SECONDS or attempt == 2:
                        raise RateLimited(f"GitHub asks to wait {wait}s")
                    time.sleep(wait)
                    continue
            if status >= 500 and method == "GET" and attempt < 2:
                time.sleep(2**attempt)
                continue
            break

        if conditional:
            self.used.add(url)
        if status == 304 and cached is not None:
            self.stats["not_modified"] += 1
            return json.loads(cached)
        if status == 404 and ok_missing:
            return None
        if not 200 <= status < 300:
            try:
                message = json.loads(raw).get("message", "")
            except (ValueError, AttributeError):
                message = ""
            raise WatchError(f"{method} {path}: HTTP {status} {message}".strip())
        if conditional:
            text = raw.decode()
            if reply.get("ETag", "").removeprefix("W/") != etag_for(headers, text):
                self.etag_mismatch = True
            if text != cached:
                self.cache[url] = text
                self.cache_changed = True
        return json.loads(raw) if raw else None

    @staticmethod
    def _rate_limit_wait(reply, raw):
        """Seconds to wait, or None when this 403/429 isn't about rate limits."""
        if reply.get("Retry-After", "").isdigit():
            return int(reply["Retry-After"])
        if reply.get("X-RateLimit-Remaining") == "0":
            return max(1, int(reply.get("X-RateLimit-Reset", "0")) - int(time.time()) + 1)
        if b"rate limit" in raw.lower():
            return MAX_WAIT_SECONDS
        return None

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def asset(self, url):
        """A small JSON file of a release. It is public, so the token stays out of it."""
        if not url.startswith("https://github.com/"):
            raise WatchError(f"refusing to download {url!r}")
        try:
            status, _, raw = self._send("GET", url, None, {"User-Agent": "reel-registry-watch"})
        except OSError as e:
            raise WatchError(f"{url}: {e}") from e
        if status != 200:
            raise WatchError(f"{url}: HTTP {status}")
        return raw

    def pages(self, path):
        page, items = 1, []
        while True:
            batch = self.get(f"{path}&per_page=100&page={page}")
            items += batch
            if len(batch) < 100:
                return items
            page += 1


def resolve_commit(gh, repo, tag):
    """The commit a tag points at now, following annotated tags."""
    ref = gh.get(f"/repos/{repo}/git/ref/tags/{urllib.parse.quote(tag, safe='')}", conditional=True)
    target = ref["object"]
    for _ in range(5):
        if not SHA.match(target["sha"]):
            break
        if target["type"] == "commit":
            return target["sha"]
        if target["type"] != "tag":
            break
        target = gh.get(f"/repos/{repo}/git/tags/{target['sha']}", conditional=True)["object"]
    raise WatchError(f"tag {tag} doesn't point at a commit")


def vendor_of(gh, recipe, release):
    """What vendor.py published, for an app whose files aren't on GitHub. Else None."""
    if recipe.package == recipe.repo:
        return None
    tag = release["tag_name"]
    asset = next((a for a in release["assets"] if a["name"] == "vendor.json"), None)
    if asset is None:
        raise WatchError(f"the release {tag} has no vendor.json")
    raw = gh.asset(asset["browser_download_url"])
    if asset.get("digest") != f"sha256:{hashlib.sha256(raw).hexdigest()}":
        raise WatchError(f"vendor.json of {tag} doesn't match GitHub's digest")
    doc = json.loads(raw)
    if (doc["package"], recipe.prefix + doc["version"]) != (recipe.package, tag):
        raise WatchError(f"vendor.json of {tag} is for {doc['package']} {doc['version']}")
    return doc


# --- keeping the PR in line with upstream ---------------------------------------------


class Watcher:
    def __init__(self, gh, repo, dry_run=False, log=print):
        self.gh, self.repo, self.dry_run, self.log = gh, repo, dry_run, log
        self.owner = repo.split("/")[0]
        self._base = self._workflows = self._open = None

    @property
    def base(self):
        if self._base is None:
            self._base = self.gh.get(f"/repos/{self.repo}")["default_branch"]
        return self._base

    @property
    def workflows(self):
        if self._workflows is None:
            self._workflows = self.workflows_on(self.base)
        return self._workflows

    @property
    def open_prs(self):
        if self._open is None:
            self._open = self.gh.pages(f"/repos/{self.repo}/pulls?state=open")
        return self._open

    def workflows_on(self, ref):
        files = self.gh.get(
            f"/repos/{self.repo}/contents/.github/workflows?ref={urllib.parse.quote(ref, safe='')}", ok_missing=True
        )
        return {f["name"] for f in files or []}

    def prs_for(self, branch):
        """Every PR for a branch, in any state."""
        head = urllib.parse.quote(f"{self.owner}:{branch}", safe="")
        prs = self.gh.pages(f"/repos/{self.repo}/pulls?state=all&head={head}")
        return [p for p in prs if p["head"]["ref"] == branch]

    def choose(self, recipe, newer):
        """The newest release nobody has decided on yet, as (entry of newer, its open PR,
        notes about the rejected ones). A PR this script closed doesn't count as a decision."""
        notes = []
        for entry in reversed(newer):
            if entry[2] and not recipe.prerelease:
                continue
            prs = self.prs_for(f"watch/{recipe.package}/{entry[0].text}")
            open_pr = next((p for p in prs if p["state"] == "open"), None)
            decided = next((p for p in prs if SUPERSEDED not in label_names(p)), None)
            if open_pr or not decided:
                return entry, open_pr, notes
            state = "merged" if decided.get("merged_at") else "closed"
            notes.append(f"{entry[0].text} skipped, #{decided['number']} is {state}")
        return None, None, notes

    def check(self, recipe):
        """Handles one recipe and returns a line for the summary."""
        releases = self.gh.get(f"/repos/{recipe.repo}/releases?per_page=100", conditional=True)
        newer = candidate_releases(recipe, releases)
        chosen, pr, notes = self.choose(recipe, newer)
        suffix = "".join(f" ({note})" for note in notes)
        if chosen is None:
            if not self.dry_run:
                self.close_others(recipe, None, None)
            current = f"up to date at {recipe.approved.text}" if recipe.approved else "every version is yanked, nothing to propose"
            return f"{current}{suffix}"
        commit = resolve_commit(self.gh, recipe.repo, chosen[1]["tag_name"])
        candidate = build_candidate(recipe, newer, chosen, commit, vendor_of(self.gh, recipe, chosen[1]))

        path = f"candidates/{recipe.package}/{candidate['new_version']}.json"
        branch = f"watch/{recipe.package}/{candidate['new_version']}"
        title = title_of(candidate)
        if self.dry_run:
            action = f"#{pr['number']} is open" if pr else "would open a PR"
            return f"{title}: {action} (dry run){suffix}"

        needed = ["lint.yml", "scan.yml"] + (["build.yml"] if candidate["gap_platforms"] else [])
        head, old, status = self.sync_branch(branch, path, candidate, needed)
        if status == "foreign" and pr is None:
            raise WatchError(f"branch {branch} exists with commits the watcher didn't make, and has no PR")
        pr, outcome = self.sync_pr(pr, branch, path, candidate, old, status)
        self.close_others(recipe, chosen[0], pr["number"])
        # Commits by others (approve.yml, a maintainer) run their own checks.
        if status != "foreign":
            self.dispatch(branch, path, head, needed)
        return f"{title}: {outcome} #{pr['number']}{suffix}"

    def is_ours(self, commit):
        message = self.gh.get(f"/repos/{self.repo}/git/commits/{commit}")["message"]
        return COMMIT_TRAILER in message

    def sync_branch(self, branch, path, candidate, needed):
        """Makes the branch hold the candidate file. Returns (head SHA, previous
        candidate, "created" | "updated" | "unchanged" | "foreign")."""
        git = f"/repos/{self.repo}/git"
        content = render(candidate)
        ref_path = urllib.parse.quote(f"heads/{branch}")
        ref = self.gh.get(f"{git}/ref/{ref_path}", ok_missing=True)
        old = None
        if ref:
            head = ref["object"]["sha"]
            if not self.is_ours(head):
                self.log(f"{branch}: has other commits, not touching it")
                return head, None, "foreign"
            file = self.gh.get(f"/repos/{self.repo}/contents/{urllib.parse.quote(path)}?ref={head}", ok_missing=True)
            text = base64.b64decode(file["content"]).decode() if file else ""
            # A branch older than a workflow can't run it, so move it to the current base.
            missing = (set(needed) & self.workflows) - self.workflows_on(head)
            if text == content and not missing:
                return head, candidate, "unchanged"
            try:
                old = json.loads(text)
            except ValueError:
                old = None

        base = self.gh.get(f"{git}/ref/heads/{urllib.parse.quote(self.base)}")["object"]["sha"]
        tree = self.gh.request(
            "POST",
            f"{git}/trees",
            {
                "base_tree": self.gh.get(f"{git}/commits/{base}")["tree"]["sha"],
                "tree": [{"path": path, "mode": "100644", "type": "blob", "content": content}],
            },
        )["sha"]
        message = f"{title_of(candidate)}\n\n{COMMIT_TRAILER}"
        commit = self.gh.request("POST", f"{git}/commits", {"message": message, "tree": tree, "parents": [base]})["sha"]
        if ref:
            self.gh.request("PATCH", f"{git}/refs/{ref_path}", {"sha": commit, "force": True})
            return commit, old, "updated"
        self.gh.request("POST", f"{git}/refs", {"ref": f"refs/heads/{branch}", "sha": commit})
        return commit, None, "created"

    def sync_pr(self, pr, branch, path, candidate, old, status):
        issues = f"/repos/{self.repo}/issues"
        text = {"title": title_of(candidate), "body": body_of(candidate, path)}
        outcome = "unchanged"
        if pr is None:
            pr = self.gh.request("POST", f"/repos/{self.repo}/pulls", {**text, "head": branch, "base": self.base})
            outcome = "opened"
        elif status != "foreign" and (
            pr["title"] != text["title"] or marker_of(render(candidate)) not in (pr["body"] or "")
        ):
            self.gh.request("PATCH", f"/repos/{self.repo}/pulls/{pr['number']}", text)
            outcome = "updated"
        elif status == "updated":
            outcome = "updated"
        if LABEL not in label_names(pr):
            self.gh.request("POST", f"{issues}/{pr['number']}/labels", {"labels": [LABEL]})
        if SUPERSEDED in label_names(pr):
            # Someone reopened it, so closing it from now on is a decision again.
            self.gh.request("DELETE", f"{issues}/{pr['number']}/labels/{SUPERSEDED}")
        if old and old.get("commit") != candidate["commit"]:
            note = (
                f"⚠️ Upstream moved the tag {code(candidate['tag'])}: it was {code(old.get('commit'))} and is now "
                f"{code(candidate['commit'])}. The checks run again on the new commit."
            )
            self.gh.request("POST", f"{issues}/{pr['number']}/comments", {"body": note})
        return pr, outcome

    def close_others(self, recipe, version, number):
        """Closes this app's other PRs: older ones, and ones that can't be approved any more.
        number is the PR for the chosen version, both are None when there is nothing to
        propose. PRs with commits by others stay open and only get a comment."""
        prefix = f"watch/{recipe.package}/"
        for pr in self.open_prs:
            ref, head_repo = pr["head"]["ref"], pr["head"]["repo"]
            if pr["number"] == number or not ref.startswith(prefix):
                continue
            if not head_repo or head_repo["full_name"].lower() != self.repo.lower():
                continue  # a fork may use any branch name
            other = parse_version(ref[len(prefix):])
            if other is None:
                continue
            if version and other.key < version.key:
                reason = f"Superseded by #{number}."
            else:
                reason = "This version isn't proposed any more: upstream withdrew it, or the recipe already covers it."
                if number:
                    reason += f" #{number} takes its place."
            issue = f"/repos/{self.repo}/issues/{pr['number']}"
            if not self.is_ours(pr["head"]["sha"]):
                comments = self.gh.pages(f"{issue}/comments?sort=created")
                if not any(LEFT_OPEN in (c["body"] or "") for c in comments):
                    note = f"{reason} This branch has commits that the watcher didn't make, so the PR stays open."
                    self.gh.request("POST", f"{issue}/comments", {"body": f"{note}\n\n{LEFT_OPEN}"})
                self.log(f"#{pr['number']} has other commits, left open")
                continue
            # The label comes first: without it, a closed PR counts as rejected.
            self.gh.request("POST", f"{issue}/labels", {"labels": [SUPERSEDED]})
            self.gh.request("POST", f"{issue}/comments", {"body": reason})
            self.gh.request("PATCH", f"/repos/{self.repo}/pulls/{pr['number']}", {"state": "closed"})
            self.gh.request("DELETE", f"/repos/{self.repo}/git/refs/{urllib.parse.quote(f'heads/{ref}')}")
            self.log(f"#{pr['number']} closed: {reason}")

    def dispatch(self, branch, path, head, needed):
        """Starts each workflow on the PR branch, unless it was already started for this
        commit. Only dispatched runs count: GitHub also creates a pull_request run for the
        PR, but for a PR opened with GITHUB_TOKEN that one waits for a maintainer's approval.
        """
        for workflow in needed:
            if workflow not in self.workflows:
                self.log(f"::warning::{workflow} isn't on {self.base} yet, not started for {branch}")
                continue
            base = f"/repos/{self.repo}/actions/workflows/{workflow}"
            if self.gh.get(f"{base}/runs?head_sha={head}&event=workflow_dispatch&per_page=1")["total_count"]:
                continue
            inputs = {} if workflow == "lint.yml" else {"candidate": path}
            self.gh.request("POST", f"{base}/dispatches", {"ref": branch, "inputs": inputs})
            self.log(f"started {workflow} on {branch}")


# --- entry point ----------------------------------------------------------------------


def run(root, gh, repo, only="", dry_run=False, log=print):
    """Checks every recipe. Returns ([(app, result)], failed)."""
    watcher = Watcher(gh, repo, dry_run, log)
    results, failed = [], False
    for path in sorted(root.glob("pkgs/**/registry.yaml")):
        name = path.parent.relative_to(root / "pkgs").as_posix()
        if only and name.lower() != only.lower():
            continue
        try:
            sidecar_path = path.with_name("reel.toml")
            sidecar = tomllib.loads(sidecar_path.read_text()) if sidecar_path.exists() else {}
            for pkg in load_yaml(path)["packages"]:
                results.append((name, watcher.check(parse_recipe(pkg, sidecar, repo))))
        except RateLimited as e:
            gh.stopped = True
            log(f"::warning::Stopped at {name}, the next run continues: {e}")
            results.append((name, f"stopped by the rate limit: {e}"))
            break
        except Exception as e:  # one app's failure must not stop the others
            failed = True
            detail = " ".join(f"{type(e).__name__}: {e}".split())
            log(f"::error::{name}: {detail}")
            results.append((name, f"failed: {detail}"))
    if only and not results:
        failed = True
        log(f"::error::no recipe for {only!r}")
    return results, failed


def main():
    root = pathlib.Path(__file__).resolve().parent.parent
    only = os.environ.get("WATCH_PACKAGE", "").strip()
    cache_path = os.environ.get("WATCH_CACHE")
    cache = {}
    if cache_path and os.path.exists(cache_path):
        try:
            cache = json.loads(pathlib.Path(cache_path).read_text())
        except ValueError:
            print("ignoring an unreadable cache")

    gh = GitHub(os.environ.get("GITHUB_TOKEN", ""), cache)
    results, failed = run(
        root,
        gh,
        os.environ.get("GITHUB_REPOSITORY") or "uxsoft/reel-registry",
        only,
        os.environ.get("WATCH_DRY_RUN") == "true",
    )

    for name, result in results:
        print(f"{name}: {result}")
    print(f"{gh.stats['requests']} API requests, {gh.stats['not_modified']} not modified (304), {gh.remaining} left")

    if gh.etag_mismatch:
        print("::warning::GitHub computes ETags differently now, so nothing answers 304. Update etag_for().")

    if cache_path and gh.cache_changed:
        # A complete run drops entries nothing asked for any more.
        keep = gh.cache if only or failed or gh.stopped else {u: e for u, e in gh.cache.items() if u in gh.used}
        path = pathlib.Path(cache_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(keep))
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as f:
            f.write(f"cache_changed={'true' if gh.cache_changed else 'false'}\n")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write("| App | Result |\n|---|---|\n")
            f.writelines(f"| {name} | {code(result)} |\n" for name, result in results)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
