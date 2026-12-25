"""Tests for approve.py and yank.py. The git side runs against a real local remote.
Needs git, yq, argd and conftest on PATH."""

import copy
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import allowlist  # noqa: E402
import approve  # noqa: E402
import registry  # noqa: E402
import scan  # noqa: E402
import watch  # noqa: E402
import yank  # noqa: E402

COMMIT, DIGEST = "a" * 40, "1" * 64
PACKAGE, BRANCH = "uxsoft/girard-rs", "watch/uxsoft/girard-rs/0.1.67"
CANDIDATE = "candidates/uxsoft/girard-rs/0.1.67.json"
RECIPE = "pkgs/uxsoft/girard-rs/registry.yaml"


def git(folder, *args):
    out = subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True, text=True, env={
        "PATH": "/usr/bin:/bin", "HOME": "/nonexistent", **registry.BOT})  # fmt: skip
    return out.stdout.strip()


class FakeGitHub:
    def __init__(self, test):
        self.test, self.calls, self.comments = test, [], []
        self.pr = {
            "number": 7, "state": "open", "labels": [],
            "head": {"ref": BRANCH, "sha": test.head}, "base": {"ref": "main"},
        }  # fmt: skip
        self.run = {
            "id": 5, "run_attempt": 1, "status": "completed", "path": ".github/workflows/scan.yml", "event": "workflow_dispatch",
            "head_repository": {"full_name": scan.REPO}, "head_branch": BRANCH, "head_sha": test.head,
        }  # fmt: skip
        self.files = [{"filename": CANDIDATE, "status": "added"}]
        self.lint = "success"
        self.tag_commit = COMMIT
        self.refuse_merges, self.on_merge = 0, lambda: None

    def pages(self, path):
        if "/pulls?" in path:
            return [self.pr] if self.pr["state"] == "open" else []
        return self.files if "/files" in path else self.comments

    def get(self, path, ok_missing=False, conditional=False):
        path = urllib.parse.unquote(path)
        if "/actions/runs/" in path:
            return self.run
        if "/lint.yml/" in path:
            return {"workflow_runs": [{"status": "completed", "conclusion": self.lint, "html_url": "u"}]}
        if "/git/ref/tags/" in path:
            return {"object": {"type": "commit", "sha": self.tag_commit}}
        if "/pulls/" in path:
            return self.pr
        return self.test.releases.get(path.removeprefix("/repos/"))

    def request(self, method, path, body=None, ok_missing=False):
        self.calls.append((method, path, body))
        if path.endswith("/merge"):
            self.on_merge()
            if self.refuse_merges:
                self.refuse_merges -= 1
                raise watch.WatchError("PUT merge: HTTP 405 Base branch was modified")
            self.test.assertEqual(body["sha"], git(self.test.remote, "rev-parse", BRANCH))
            self.pr["state"] = "closed"
        elif path.endswith("/comments"):
            self.comments.append({"id": 1, "body": body["body"], "user": {"type": "Bot"}})
        elif path.endswith("/labels"):
            self.pr["labels"] += [{"name": n} for n in body["labels"]]

    def did(self, text):
        return [c for c in self.calls if text in c[1]]


def fixed_versions(text, tag):
    """A real recipe with a known allow-list. The live one changes with every approval and
    yank, and these tests must not depend on that: approvals wait for them."""
    text = re.sub(r'(?m)^ +- version_constraint: Version == .*\n +error_message: .*\n', "", text)
    text, count = re.subn(r"(?m)^( +version_constraint: )Version in \[.*\]$", rf'\g<1>Version in ["{tag}"]', text)
    assert count == 1
    return text


class Repo(unittest.TestCase):
    """A remote that holds the real registry with fixed versions and a gap build, and a clone of it."""

    VERSIONS = {RECIPE: "v0.1.66", "pkgs/tobi/disktree/registry.yaml": "v0.11.0"}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = pathlib.Path(folder.name)
        self.remote, self.clone, self.other = base / "remote", base / "clone", base / "other"
        seed = base / "seed"
        seed.mkdir()
        files = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "pkgs", "policy", "registry.yaml", "aqua.yaml", "aqua-checksums.json"],
            check=True, capture_output=True, text=True,
        ).stdout.split("\n")[:-1]  # fmt: skip
        for name in files:
            (seed / name).parent.mkdir(parents=True, exist_ok=True)
            (seed / name).write_bytes((ROOT / name).read_bytes())
        (seed / RECIPE).write_text((ROOT / "scripts/tests/fixtures/girard-gap.yaml").read_text())
        for name, tag in self.VERSIONS.items():
            (seed / name).write_text(fixed_versions((seed / name).read_text(), tag))
        scan.run("argd", "generate-registry", cwd=seed)
        git(seed, "init", "-q", "-b", "main")
        git(seed, "add", ".")
        git(seed, "commit", "-qm", "base")
        self.main = git(seed, "rev-parse", "HEAD")
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(self.remote)], check=True)
        git(self.remote, "config", "uploadpack.allowAnySHA1InWant", "true")
        for path in (self.clone, self.other):
            subprocess.run(["git", "clone", "-q", str(self.remote), str(path)], check=True)

    def push_to_main(self, path, text):
        git(self.other, "pull", "-q", "origin", "main")
        (self.other / path).parent.mkdir(parents=True, exist_ok=True)
        (self.other / path).write_text(text)
        git(self.other, "add", ".")
        git(self.other, "commit", "-qm", "someone else")
        git(self.other, "push", "-q", "origin", "HEAD:main")

    def show(self, ref, path):
        return git(self.remote, "show", f"{ref}:{path}") + "\n"


class Approve(Repo):
    def setUp(self):
        super().setUp()
        base = f"https://github.com/{PACKAGE}/releases/download/v0.1.67/"
        names = ("girard-0.1.67-linux-x86_64.tar.gz", "girard-0.1.67-macos-arm64.tar.gz", "SHA256SUMS")
        candidate = {
            "package": PACKAGE, "alias": "girard", "new_version": "0.1.67", "tag": "v0.1.67", "commit": COMMIT,
            "assets": [{"name": n, "size": 1, "digest": f"sha256:{DIGEST}", "url": base + n} for n in names],
        }  # fmt: skip
        raw = json.dumps(candidate)
        git(self.other, "checkout", "-q", "-b", BRANCH)
        (self.other / CANDIDATE).parent.mkdir(parents=True)
        (self.other / CANDIDATE).write_text(raw)
        git(self.other, "add", ".")
        git(self.other, "commit", "-qm", "candidate\n\nReel-Watch: candidate")
        git(self.other, "push", "-q", "origin", BRANCH)
        self.head = git(self.other, "rev-parse", "HEAD")
        git(self.other, "checkout", "-q", "main")

        pkg = allowlist.package_of(allowlist.parse((self.clone / RECIPE).read_text()))
        self.plan = scan.make_plan(candidate, pkg, hashlib.sha256(raw.encode()).hexdigest())
        checks = [scan.result(i, "pass", "ok") for i in scan.expected_checks(self.plan)]
        info = {"id": 5, "attempt": 1, "url": "https://github.com/x/actions/runs/5", "head_sha": self.head}
        digests = {a["platform"]: DIGEST for a in self.plan["archives"]}
        self.record = scan.make_record(self.plan, checks, digests, info, "2026-12-01T00:00:00Z")

        build = {"package": PACKAGE, "version": "0.1.67", "commit": COMMIT, "archives": [
            {"platform": "linux/arm64", "name": "girard-0.1.67-linux-aarch64.tar.gz", "sha256": DIGEST}]}  # fmt: skip
        raw_build = json.dumps(build).encode()
        self.releases = {
            f"{PACKAGE}/releases/tags/v0.1.67": {"assets": candidate["assets"]},
            f"{scan.REPO}/releases/tags/girard-rs-v0.1.67": {"assets": [
                {"name": "girard-0.1.67-linux-aarch64.tar.gz", "digest": f"sha256:{DIGEST}"},
                {"name": "build.json", "digest": None, "browser_download_url": raw_build}]},
        }  # fmt: skip
        patcher = mock.patch.object(scan, "fetch_small", side_effect=lambda url: url)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.gh = FakeGitHub(self)

    def approve(self, **kwargs):
        record = copy.deepcopy(self.record)
        return approve.approve(self.gh, approve.Publisher(self.clone), 5, record, sleep=lambda s: None, **kwargs)

    def fail(self, id, findings=()):
        for c in self.record["checks"]:
            if c["id"] == id:
                c.update(status="fail", summary="bad `x` | y", findings=list(findings))

    def assert_untouched(self):
        self.assertEqual(git(self.remote, "rev-parse", BRANCH), self.head)
        self.assertEqual(self.gh.pr["state"], "open")

    def test_green_scan_is_merged(self):
        self.assertIn("is approved", self.approve())
        commit = git(self.remote, "rev-parse", BRANCH)
        self.assertEqual(git(self.remote, "show", "-s", "--format=%P", commit).split(), [self.head, self.main])
        self.assertNotIn("Reel-Watch", git(self.remote, "show", "-s", "--format=%B", commit))
        self.assertEqual(git(self.remote, "diff", "--name-only", self.main, commit).split("\n"), [
            CANDIDATE, RECIPE, "registry.yaml", "scans/uxsoft/girard-rs/0.1.67.json"])  # fmt: skip
        self.assertIn('["v0.1.66", "v0.1.67"]', self.show(commit, RECIPE))
        self.assertIn('["v0.1.66", "v0.1.67"]', self.show(commit, "registry.yaml"))
        self.assertEqual(json.loads(self.show(commit, "scans/uxsoft/girard-rs/0.1.67.json")), self.record)

    def test_red_check_blocks(self):
        self.fail("clamav:linux/amd64", [scan.finding("Eicar-Test", "eicar.com")])
        self.assertIn("is blocked: clamav:linux/amd64", self.approve())
        self.assert_untouched()
        self.assertEqual(self.gh.pr["labels"], [{"name": "blocked"}])
        self.assertIn("Eicar-Test", self.gh.comments[0]["body"])
        self.assertEqual(self.gh.did("/merge"), [])
        self.approve()
        self.assertEqual(len(self.gh.comments), 1)  # updated, not repeated

    def test_missing_runner_repeats_the_scan_a_few_times(self):
        self.fail("smoke:darwin/arm64:macos-15")
        mac = next(c for c in self.record["checks"] if c["id"] == "smoke:darwin/arm64:macos-15")
        mac["summary"] = f"{scan.NO_RUNNER}: u"
        self.assertIn("attempt 2", self.approve())
        self.assertEqual([c[1].rsplit("/", 1)[1] for c in self.gh.calls], ["rerun-failed-jobs"])
        self.gh.run["run_attempt"] = self.record["run"]["attempt"] = approve.MAX_SCAN_ATTEMPTS
        self.assertIn("is blocked", self.approve())
        self.gh.run["run_attempt"] = self.record["run"]["attempt"] = 1
        self.fail("clamav:linux/amd64")
        self.assertIn("is blocked", self.approve())
        self.assertEqual(len(self.gh.did("rerun-failed-jobs")), 1)

    def test_the_records_own_verdict_is_not_believed(self):
        self.fail("smoke:darwin/arm64:macos-15")
        self.record["verdict"] = "passed"
        self.assertIn("is blocked", self.approve())
        self.record["checks"] = [c for c in self.record["checks"] if not c["id"].startswith("yara")]
        self.assertIn("yara:linux/amd64", self.approve())

    def test_only_maintainers_accept_one_or_two_engines(self):
        self.fail("virustotal:linux/amd64", [scan.finding("app", "x", engines=2)])
        self.assertIn("is blocked", self.approve())
        self.assertEqual({label["name"] for label in self.gh.pr["labels"]}, {"blocked", "needs-maintainer"})
        self.assertIn("accept_virustotal", self.gh.comments[0]["body"])
        with self.assertRaises(scan.ScanError):
            self.approve(accept_reason="fine", actor="github-actions[bot]")
        self.assert_untouched()
        self.assertIn("is approved", self.approve(accept_reason="known false positive", actor="someone"))
        record = json.loads(self.show(BRANCH, "scans/uxsoft/girard-rs/0.1.67.json"))
        self.assertEqual((record["accepted"]["by"], record["verdict"]), ("someone", "passed"))

    def test_nothing_else_can_be_accepted(self):
        self.fail("virustotal:linux/amd64", [scan.finding("app", "x", engines=3)])
        with self.assertRaises(scan.ScanError):
            self.approve(accept_reason="fine", actor="someone")
        self.fail("virustotal:linux/amd64", [scan.finding("app", "x", engines=1)])
        self.fail("clamav:linux/amd64")
        with self.assertRaises(scan.ScanError):
            self.approve(accept_reason="fine", actor="someone")

    def test_closed_or_updated_pr_is_left_alone(self):
        self.gh.pr["head"]["sha"] = "f" * 40
        with self.assertRaises(approve.Outdated):
            self.approve()
        self.gh.pr["state"] = "closed"
        with self.assertRaises(approve.Outdated):
            self.approve()
        self.assertEqual(self.gh.calls, [])

    def test_foreign_runs_are_refused(self):
        good = dict(self.gh.run)
        for change in ({"path": ".github/workflows/x.yml"}, {"event": "pull_request"}, {"head_repository": {"full_name": "fork/x"}}):
            self.gh.run = good | change
            with self.assertRaises(scan.ScanError, msg=change):
                self.approve()

    def test_pr_may_only_hold_the_candidate(self):
        self.gh.files.append({"filename": "scripts/scan.py", "status": "modified"})
        with self.assertRaisesRegex(scan.ScanError, "nothing else"):
            self.approve()

    def test_record_must_match_the_candidate(self):
        self.record["tag"] = "v9.9.9"
        with self.assertRaises(scan.ScanError):
            self.approve()

    def test_changed_files_block(self):
        gap = self.releases[f"{scan.REPO}/releases/tags/girard-rs-v0.1.67"]
        gap["assets"][0]["digest"] = "sha256:" + "2" * 64
        self.assertIn("is blocked: unchanged", self.approve())
        gap["assets"][0]["digest"] = f"sha256:{DIGEST}"
        gap["assets"][1]["browser_download_url"] = b'{"commit": "other"}'
        self.assertIn("is blocked: unchanged", self.approve())
        self.assert_untouched()

    def test_moved_tag_and_red_lint_block(self):
        self.gh.tag_commit = "e" * 40
        self.assertIn("is blocked: unchanged", self.approve())
        self.gh.tag_commit, self.gh.lint = COMMIT, "failure"
        self.assertIn("is blocked: lint", self.approve())
        self.assert_untouched()

    def test_main_moves_during_the_merge(self):
        self.gh.refuse_merges = 1
        disktree = "pkgs/tobi/disktree/registry.yaml"
        changed = (self.clone / disktree).read_text().replace("A treemap for", "The treemap for")
        self.gh.on_merge = lambda: self.gh.refuse_merges and self.push_to_main(disktree, changed)
        self.assertIn("is approved", self.approve())
        self.assertIn("The treemap for", self.show(BRANCH, "registry.yaml"))

    def test_yanked_during_the_merge(self):
        self.gh.refuse_merges = 1
        text = (self.clone / RECIPE).read_text()
        yanked = allowlist.yank(allowlist.add(text, "v0.1.67"), "v0.1.67")
        self.gh.on_merge = lambda: self.gh.refuse_merges and self.push_to_main(RECIPE, yanked)
        with self.assertRaisesRegex(allowlist.AllowListError, "is yanked"):
            self.approve()
        self.assert_untouched()

    def test_failed_merge_gives_the_branch_back(self):
        self.gh.refuse_merges = 99
        with self.assertRaisesRegex(scan.ScanError, "could not merge"):
            self.approve()
        self.assert_untouched()


class Yank(Repo):
    def yank(self, version, app="girard", by="someone"):
        env = {"GITHUB_REF_NAME": "main", "APP": app, "VERSION": version, "REASON": "bad\nbuild", "ACTOR": by}
        with mock.patch.dict("os.environ", env), mock.patch.object(yank, "ROOT", self.clone):
            yank.main()

    def test_last_version(self):
        self.yank("0.1.66")
        for path in (RECIPE, "registry.yaml"):
            text = self.show("main", path)
            self.assertIn("version_constraint: Version in []", text)
            self.assertIn('version_constraint: Version == "v0.1.66"', text)
            self.assertIn("girard v0.1.66 was yanked by reel-registry: see scans/uxsoft/girard-rs/0.1.66.json", text)
        record = json.loads(self.show("main", "scans/uxsoft/girard-rs/0.1.66.json"))
        self.assertEqual((record["verdict"], record["yank"]["reason"]), ("unscanned", "bad build"))

    def test_names_and_spellings(self):
        self.yank("v0.11.0", app="Tobi/Disktree")
        self.assertIn("Version in []", self.show("main", "pkgs/tobi/disktree/registry.yaml"))

    def test_on_top_of_a_newer_main(self):
        self.push_to_main("README.md", "x")
        self.yank("0.1.66")
        self.assertEqual(self.show("main", "README.md"), "x\n")

    def test_refusals(self):
        for kwargs in ({"version": "0.1.65"}, {"version": "0.1.66", "app": "nope"}, {"version": "0.1.66", "by": "x[bot]"}):
            with self.assertRaises(scan.ScanError, msg=kwargs):
                self.yank(**kwargs)
        self.assertEqual(git(self.remote, "rev-parse", "main"), self.main)


if __name__ == "__main__":
    unittest.main()
