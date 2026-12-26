#!/usr/bin/env python3
"""Acts on the result of a scan run. Run by .github/workflows/approve.yml from the default
branch, so a PR can't change this code.

  approve.py <run id> <record.json>

Passed: adds the tag to the recipe's allow-list, regenerates registry.yaml, commits both with
the scan record to the PR branch and merges the PR. Blocked: labels the PR and comments.

The record comes from a run on the PR branch. It is only believed after checking which run made
it, and its verdict is worked out again here. Needs a full checkout, argd, conftest and yq.
Environment: GITHUB_TOKEN, ACTOR, ACCEPT_VIRUSTOTAL (a maintainer's reason, may be empty).
"""

import dataclasses
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import time
import tomllib
import urllib.parse

import allowlist
import registry
import scan
import vendor
import watch
from scan import REPO, ScanError

BLOCKED = "blocked"
NEEDS_MAINTAINER = "needs-maintainer"
MARKER = "<!-- reel-approve -->"
LINT_WAIT = 10 * 60
MERGE_ATTEMPTS = 5
MAX_SCAN_ATTEMPTS = 4


class Outdated(Exception):
    """The run no longer describes the PR. Nothing to do: a newer run will."""


@dataclasses.dataclass
class Decision:
    record: dict
    blockers: list
    may_accept: bool


# --- is this record about this PR? ----------------------------------------------------


def find_pr(gh, run_info):
    """The open PR a scan run belongs to."""
    if (
        run_info["path"].split("@")[0] != ".github/workflows/scan.yml"
        or run_info["event"] != "workflow_dispatch"
        or run_info["head_repository"]["full_name"] != REPO
    ):
        raise ScanError("this isn't a dispatched scan.yml run of this repository")
    branch, owner = run_info["head_branch"], REPO.split("/")[0]
    head = urllib.parse.quote(f"{owner}:{branch}", safe="")
    prs = [p for p in gh.pages(f"/repos/{REPO}/pulls?state=open&head={head}") if p["head"]["ref"] == branch]
    if not prs:
        raise Outdated(f"{branch} has no open PR")
    pr = prs[0]
    if pr["head"]["sha"] != run_info["head_sha"]:
        raise Outdated(f"#{pr['number']} has moved on from the scanned commit {run_info['head_sha']}")
    base = pr["base"]["ref"]
    if base != "main" and not base.startswith("test/"):
        raise ScanError(f"#{pr['number']} targets {base}, not main")
    return pr


def check_record(gh, record, run_info, pr):
    """Ties the record to the run, and the PR to the one candidate file that was scanned."""
    scanned = record.get("run") or {}
    if (scanned.get("id"), scanned.get("attempt")) != (run_info["id"], run_info["run_attempt"]):
        raise Outdated("the record is from another attempt of this run")
    if scanned["head_sha"] != pr["head"]["sha"]:
        raise ScanError("the record is for another commit")
    path = f"candidates/{record['package']}/{record['version']}.json"
    if pr["base"]["ref"] == "main" and pr["head"]["ref"] != f"watch/{record['package']}/{record['version']}":
        raise ScanError("the branch name doesn't match the record")
    files = [(f["filename"], f["status"]) for f in gh.pages(f"/repos/{REPO}/pulls/{pr['number']}/files?")]
    if files not in ([(path, "added")], [(path, "modified")]):
        raise ScanError(f"the PR must change {path} and nothing else")


def check_candidate(raw, record):
    if hashlib.sha256(raw).hexdigest() != record["run"]["candidate_sha256"]:
        raise ScanError("the candidate file isn't the one that was scanned")
    candidate = json.loads(raw)
    for ours, theirs in (("package", "package"), ("version", "new_version"), ("tag", "tag"), ("commit", "commit")):
        if record[ours] != candidate[theirs]:
            raise ScanError(f"the record and the candidate disagree on {ours}")
    if (record.get("vars") or {}) != (candidate.get("vendor") or {}).get("vars", {}):
        raise ScanError("the record and the candidate disagree on the template variables")


# --- did it pass, and does that still hold? -------------------------------------------


def sidecar_of(publisher, base, package):
    """reel.toml on the base branch. Without one the defaults apply, as for a command-line
    program. If only reading it failed, that can block the version, but not approve it."""
    try:
        return tomllib.loads(publisher.read(base, f"pkgs/{package}/reel.toml"))
    except scan.ScanError:
        return None


def judge(record, pkg, sidecar=None):
    """Works the verdict out from the checks. The recipe on the base branch says which
    platforms and checks there must be, not the record."""
    targets, gaps = watch.supported_targets(pkg), watch.gap_platforms(pkg, REPO)
    archives = {a["platform"]: a for a in record["archives"]}
    if sorted(archives) != sorted(targets) or len(record["archives"]) != len(targets):
        raise ScanError("the record doesn't cover the recipe's platforms, start the scan again")
    for target in targets:
        expected = scan.resolve_archive(pkg, record["tag"], target, record.get("vars"))["url"]
        if urllib.parse.unquote(archives[target]["url"]) != urllib.parse.unquote(expected):
            raise ScanError(f"the recipe changed since the scan ({target}), start the scan again")
    expected = scan.expected_checks({"gap_tag": bool(gaps), "ubuntu": scan.ubuntu_of(sidecar), "archives": [{"platform": t} for t in targets]})
    _, blockers = scan.verdict_of(record["checks"], expected)
    return Decision(record, blockers, bool(blockers) and all(scan.acceptable(b) for b in blockers))


def lint_blocker(gh, head_sha, sleep=time.sleep):
    """The dispatched lint run of the PR's head. The pull_request run waits for approval."""
    path = f"/repos/{REPO}/actions/workflows/lint.yml/runs?head_sha={head_sha}&event=workflow_dispatch&per_page=1"
    for _ in range(LINT_WAIT // 20):
        run_info = next(iter(gh.get(path)["workflow_runs"]), None)
        if run_info and run_info["status"] == "completed":
            if run_info["conclusion"] == "success":
                return None
            return scan.result("lint", "fail", f"lint.yml ended with {run_info['conclusion']}: {run_info['html_url']}")
        sleep(20)
    return scan.result("lint", "fail", "lint.yml didn't finish for this commit")


def changed_since(gh, record):
    """Blockers for files that aren't the scanned ones any more. A release can be edited."""
    problems = []
    if all(a["source"] == "vendor" for a in record["archives"]):
        return [scan.result("unchanged", "fail", p) for p in changed_vendor_release(gh, record)]
    if watch.resolve_commit(gh, record["package"], record["tag"]) != record["commit"]:
        problems.append("upstream moved the tag since the scan")
    releases = {}
    for a in record["archives"]:
        if a["source"] == "gap-build":
            repo, tag = REPO, scan.gap_release_tag(a["url"])
        else:
            repo, tag = record["package"], record["tag"]
        if (repo, tag) not in releases:
            releases[repo, tag] = gh.get(f"/repos/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}", ok_missing=True)
        release = releases[repo, tag]
        asset = next((x for x in (release or {}).get("assets", []) if x["name"] == a["name"]), None)
        if asset is None:
            problems.append(f"{a['name']} is gone from its release")
        elif scan.digest_of(asset) != a["sha256"]:
            problems.append(f"{a['name']} was replaced since the scan")
    gap_tag = next((scan.gap_release_tag(a["url"]) for a in record["archives"] if a["source"] == "gap-build"), None)
    if gap_tag and not problems:
        release = releases[REPO, gap_tag]
        build = scan.read_build(gh, release)
        digests = scan.check_build(build, release, record) if build else None
        if digests != {a["platform"]: a["sha256"] for a in record["archives"] if a["source"] == "gap-build"}:
            problems.append("build.json changed since the scan")
    return [scan.result("unchanged", "fail", p) for p in problems]


def changed_vendor_release(gh, record):
    """The vendor's files aren't on GitHub, but the checksums that mise compares them with are.
    They must be the scanned ones. If the vendor replaces a file, the install fails."""
    if watch.resolve_commit(gh, REPO, record["tag"]) != record["commit"]:
        return [f"the tag {record['tag']} was moved since the scan"]
    release = gh.get(f"/repos/{REPO}/releases/tags/{urllib.parse.quote(record['tag'], safe='')}", ok_missing=True)
    asset = next((x for x in (release or {}).get("assets", []) if x["name"] == "SHA256SUMS"), None)
    if asset is None:
        return ["SHA256SUMS is gone from its release"]
    if scan.digest_of(asset) != hashlib.sha256(vendor.sums(record["archives"]).encode()).hexdigest():
        return ["SHA256SUMS doesn't hold exactly the scanned files"]
    return []


def scan_again(gh, run_info, blockers, sleep=time.sleep):
    """Repeats the failed jobs when GitHub's lack of runners is all that went wrong, which
    happens a lot with macOS. The new attempt starts approve.yml again."""
    if run_info["run_attempt"] >= MAX_SCAN_ATTEMPTS or not all(b["summary"].startswith(scan.NO_RUNNER) for b in blockers):
        return False
    path = f"/repos/{REPO}/actions/runs/{run_info['id']}"
    for _ in range(30):  # the run that started us is about to end
        if gh.get(path)["status"] == "completed":
            gh.request("POST", f"{path}/rerun-failed-jobs")
            return True
        sleep(10)
    return False


# --- the outcome ----------------------------------------------------------------------


def comment_body(decision, run_id, done=None):
    record, lines = decision.record, []
    name = f"{record['alias']} {record['version']}"
    link = f"[Scan]({record['run']['url']})"
    if done:
        lines.append(f"✅ {name} passed the scan and is approved. {link}")
    else:
        lines.append(f"⛔ **{name} is blocked.** It stays uninstallable. {link} (the full record is its `scan-record` artifact)")
        lines += ["", "| Blocking check | Result |", "|---|---|"]
        idle = [b for b in decision.blockers if b["summary"].startswith(scan.DID_NOT_RUN)]
        for b in [b for b in decision.blockers if b not in idle]:
            lines.append(f"| {watch.code(b['id'])} | {watch.code(b['summary'])} |")
            lines += [f"| | {watch.code(f['id'])}: {watch.code(f['message'])} |" for f in b["findings"][:10]]
        if idle:
            lines.append(f"| {len(idle)} more | didn't run: {', '.join(watch.code(b['id']) for b in idle)} |")
        lines.append("")
        if decision.may_accept:
            lines += [
                "Only 1-2 VirusTotal engines object, which is often a false positive. If you checked it, a maintainer can accept it:",
                "```sh",
                f"gh workflow run approve.yml -R {REPO} -f run_id={run_id} -f accept_virustotal='<why it is a false positive>'",
                "```",
            ]
        else:
            lines.append(f"After a temporary problem, scan again with `gh run rerun {run_id} -R {REPO} --failed`. Closing this PR rejects the version.")
    warnings = [c for c in record["checks"] if c["status"] == "warn"]
    if warnings:
        lines += ["", f"<details><summary>{len(warnings)} warnings, which don't block</summary>", "", "| Check | Result |", "|---|---|"]
        lines += [f"| {watch.code(c['id'])} | {watch.code(c['summary'])} |" for c in warnings]
        lines += ["", "</details>"]
    return "\n".join([*lines, "", MARKER])


def set_comment(gh, number, body):
    comments = gh.pages(f"/repos/{REPO}/issues/{number}/comments?sort=created")
    ours = next((c for c in comments if MARKER in (c["body"] or "") and c["user"]["type"] == "Bot"), None)
    if ours:
        gh.request("PATCH", f"/repos/{REPO}/issues/comments/{ours['id']}", {"body": body})
    else:
        gh.request("POST", f"/repos/{REPO}/issues/{number}/comments", {"body": body})


def set_labels(gh, pr, wanted):
    issue, current = f"/repos/{REPO}/issues/{pr['number']}/labels", watch.label_names(pr)
    if wanted - current:
        gh.request("POST", issue, {"labels": sorted(wanted - current)})
    for label in ({BLOCKED, NEEDS_MAINTAINER} & current) - wanted:
        gh.request("DELETE", f"{issue}/{label}", ok_missing=True)


class Publisher:
    """The git side of a merge, in a worktree of the base branch."""

    def __init__(self, root):
        self.root = root

    def base(self, ref):
        registry.git(self.root, "fetch", "-q", "origin", f"+refs/heads/{ref}:refs/remotes/origin/{ref}")
        return registry.git(self.root, "rev-parse", f"refs/remotes/origin/{ref}")

    def read(self, commit, path):
        registry.git(self.root, "fetch", "-q", "origin", commit)
        return scan.run("git", "-C", self.root, "show", f"{commit}:{path}").stdout

    def commit(self, base, head, record, message):
        """A merge of the base into the PR branch, plus the approval."""
        package, version = record["package"], record["version"]
        candidate = f"candidates/{package}/{version}.json"
        with tempfile.TemporaryDirectory() as folder:
            tree = pathlib.Path(folder) / "tree"
            registry.git(self.root, "worktree", "add", "-q", "--detach", tree, base)
            try:
                recipe = tree / "pkgs" / package / "registry.yaml"
                recipe.write_text(allowlist.add(recipe.read_text(), record["tag"], record.get("vars")))
                registry.write_json(tree / allowlist.scan_path(package, version), record)
                (tree / candidate).parent.mkdir(parents=True, exist_ok=True)
                (tree / candidate).write_text(self.read(head, candidate))
                registry.regenerate(tree)
                registry.git(tree, "add", "--", f"pkgs/{package}/registry.yaml", "registry.yaml", candidate, allowlist.scan_path(package, version))
                tree_id = registry.git(tree, "write-tree")
                return registry.git(tree, "commit-tree", tree_id, "-p", head, "-p", base, "-m", message)
            finally:
                registry.git(self.root, "worktree", "remove", "--force", tree)

    def push(self, commit, branch, expected):
        """Moves the branch, unless someone else moved it first."""
        ref = f"refs/heads/{branch}"
        registry.git(self.root, "push", "-q", f"--force-with-lease={ref}:{expected}", "origin", f"{commit}:{ref}")


def merge(gh, publisher, pr, record, still_valid, sleep=time.sleep):
    """Commits the approval to the PR branch and merges exactly that commit. When it can't,
    the branch goes back to the scanned commit, so that the watcher keeps looking after it."""
    branch, scanned, number = pr["head"]["ref"], pr["head"]["sha"], pr["number"]
    title = f"Approve {record['alias']} {record['version']}"
    message = f"{title}\n\nScan: {record['run']['url']}"
    on_branch, base, last = scanned, None, ""
    try:
        for attempt in range(MERGE_ATTEMPTS):
            newest = publisher.base(pr["base"]["ref"])
            if newest != base:
                base = newest
                commit = publisher.commit(base, scanned, record, message)
                publisher.push(commit, branch, on_branch)
                on_branch = commit
            sleep(5 * (attempt + 1))  # GitHub works out whether it can merge in the background
            if problems := still_valid():
                return problems
            if gh.get(f"/repos/{REPO}/pulls/{number}")["state"] != "open":
                raise Outdated(f"#{number} was closed")
            body = {
                "sha": commit,
                "merge_method": "squash",
                "commit_title": f"{title} (#{number})",
                "commit_message": f"Scan: {record['run']['url']}",
            }
            try:
                gh.request("PUT", f"/repos/{REPO}/pulls/{number}/merge", body)
            except watch.WatchError as e:
                last = str(e)
                if not re.search(r"HTTP (405|409)\b", last):
                    raise
                continue
            on_branch = None
            return []
        raise ScanError(f"could not merge after {MERGE_ATTEMPTS} attempts: {last}")
    finally:
        if on_branch not in (None, scanned):
            publisher.push(scanned, branch, on_branch)


def approve(gh, publisher, run_id, record, accept_reason="", actor="", sleep=time.sleep):
    """Returns a line for the summary."""
    run_info = gh.get(f"/repos/{REPO}/actions/runs/{run_id}")
    pr = find_pr(gh, run_info)
    number = pr["number"]
    check_record(gh, record, run_info, pr)
    check_candidate(publisher.read(pr["head"]["sha"], f"candidates/{record['package']}/{record['version']}.json").encode(), record)
    base = publisher.base(pr["base"]["ref"])
    recipe = publisher.read(base, f"pkgs/{record['package']}/registry.yaml")
    pkg = allowlist.package_of(allowlist.parse(recipe))
    if record["tag"] in allowlist.yanked(pkg):
        raise ScanError(f"{record['tag']} is yanked")

    decision = judge(record, pkg, sidecar_of(publisher, base, record["package"]))
    if accept_reason.strip():
        if not decision.may_accept:
            raise ScanError(f"only 1-{scan.MAX_ACCEPTABLE_ENGINES} VirusTotal engines can be accepted, and nothing else may block")
        record["accepted"] = {
            "check": "virustotal",
            "reason": registry.reason_text(accept_reason),
            "by": registry.person(actor),
            "at": scan.utc_now(),
        }
        decision.blockers = []
    if decision.blockers and scan_again(gh, run_info, decision.blockers, sleep):
        return f"#{number}: GitHub had no free runner, so the scan runs again (attempt {run_info['run_attempt'] + 1})"
    record["verdict"] = "blocked" if decision.blockers else "passed"
    if not decision.blockers:
        lint = lint_blocker(gh, pr["head"]["sha"], sleep)
        decision.blockers = [lint] if lint else changed_since(gh, record)
    if not decision.blockers:
        decision.blockers = merge(gh, publisher, pr, record, lambda: changed_since(gh, record), sleep)
    if decision.blockers:
        set_labels(gh, pr, {BLOCKED} | ({NEEDS_MAINTAINER} if decision.may_accept else set()))
        set_comment(gh, number, comment_body(decision, run_id))
        return f"#{number} is blocked: {', '.join(b['id'] for b in decision.blockers)}"

    set_labels(gh, pr, set())
    set_comment(gh, number, comment_body(decision, run_id, done=True))
    gh.request("DELETE", f"/repos/{REPO}/git/refs/{urllib.parse.quote('heads/' + pr['head']['ref'])}", ok_missing=True)
    return f"#{number} merged, {record['alias']} {record['version']} is approved"


def main(run_id, record_path):
    if not run_id.isdigit():
        raise ScanError("run_id must be a number")
    gh = watch.GitHub(os.environ["GITHUB_TOKEN"])
    record = json.loads(pathlib.Path(record_path).read_text())
    try:
        line = approve(
            gh, Publisher(scan.ROOT), int(run_id), record, os.environ.get("ACCEPT_VIRUSTOTAL", ""), os.environ.get("ACTOR", "")
        )
    except Outdated as e:
        line = f"Nothing to do: {e}"
    registry.summary(scan.clean(line))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    try:
        main(*sys.argv[1:])
    except (ScanError, allowlist.AllowListError, watch.WatchError) as e:
        sys.exit(f"::error::{scan.clean(e)}")
