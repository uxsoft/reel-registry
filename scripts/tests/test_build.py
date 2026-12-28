"""Tests for build.py without network. Needs yq on PATH."""

import base64
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import build  # noqa: E402
from scan import REPO, ScanError  # noqa: E402

RECIPE = f"""
packages:
  - type: github_release
    repo_owner: up
    repo_name: app
    aliases: [{{name: app}}]
    supported_envs: [linux/amd64, darwin/arm64]
    asset: app-{{{{.Version}}}}-{{{{.OS}}}}.zip
    overrides:
      - goos: linux
        type: http
        url: https://github.com/{REPO}/releases/download/app-v{{{{trimV .Version}}}}/app-{{{{trimV .Version}}}}-linux.tar.gz
        checksum: {{type: http, url: "https://github.com/{REPO}/releases/download/app-v{{{{trimV .Version}}}}/SHA256SUMS", algorithm: sha256}}
    version_constraint: Version in ["v1.0.0"]
    version_overrides:
      - version_constraint: Version == "v0.9.0"
        error_message: yanked
      - version_constraint: "true"
        error_message: not scanned
"""
COMMIT, MOVED = "a" * 40, "b" * 40
PATH = "candidates/up/app/1.1.0.json"


class FakeGitHub:
    """Keeps this registry's releases, and what was done to them in order."""

    def __init__(self):
        self.releases, self.log, self.commit, self.head, self.resolved = [], [], COMMIT, "head", 0
        self.record = None  # main's scan record

    def pages(self, path):
        return list(self.releases)

    def get(self, path, ok_missing=False, conditional=False):
        if "/contents/scans/" in path:
            if self.record is None and ok_missing:
                return None
            return {"content": base64.b64encode(json.dumps(self.record).encode()).decode()}
        if path.endswith("?ref=main"):
            return {"content": base64.b64encode(RECIPE.encode()).decode()}
        if "/git/ref/tags/" in path:
            self.resolved += 1
            return {"object": {"type": "commit", "sha": self.commit}}
        if "/git/ref/heads/" in path:
            return {"object": {"sha": self.head}} if self.head else None
        tag = path.rsplit("/", 1)[1]
        return next((r for r in self.releases if r["tag_name"] == tag and not r["draft"]), None)

    def request(self, method, path, body=None):
        id = int(path.rsplit("/", 1)[1]) if path[-1].isdigit() else None
        if method == "POST":
            release = {"id": 100 + len(self.releases), "tag_name": body["tag_name"], "draft": body["draft"], "assets": []}
            self.releases.append(release)
            self.log.append("draft")
            return release
        if method == "PATCH":
            release = next(r for r in self.releases if r["id"] == id)
            if "draft" in body:
                release["draft"] = body["draft"]
                self.log.append("go live")
        elif "/assets/" in path:
            for r in self.releases:
                for a in [a for a in r["assets"] if a["id"] == id]:
                    r["assets"].remove(a)
                    self.log.append(f"-{a['name']}")
        else:
            self.releases = [r for r in self.releases if r["id"] != id]
            self.log.append(f"delete release {id}")

    def upload(self, plan, files):
        release = [r for r in self.releases if r["tag_name"] == plan["gap_tag"]][-1]
        for f in files:
            raw = f.read_bytes()
            assert f.name not in [a["name"] for a in release["assets"]]
            release["assets"].append({
                "id": len(self.log) + 1000, "name": f.name, "browser_download_url": raw,
                "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
            })  # fmt: skip
            self.log.append(f"+{f.name}")


class Build(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        for name, text in {"pkgs/up/app/registry.yaml": RECIPE, "builds/up/app/build.sh": ""}.items():
            (self.root / name).parent.mkdir(parents=True)
            (self.root / name).write_text(text)
        self.gh = FakeGitHub()
        for name, value in {"upload": self.gh.upload}.items():
            patcher = mock.patch.object(build, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(build.scan, "fetch_small", side_effect=lambda url: url)
        patcher.start()
        self.addCleanup(patcher.stop)

    def candidate(self, **changes):
        c = {
            "schema": 1, "package": "up/app", "alias": "app", "old_version": "1.0.0", "new_version": "1.1.0", "tag": "v1.1.0",
            "commit": COMMIT, "prerelease": False, "gap_platforms": ["linux/amd64"], "skipped_versions": [], "assets": [],
        } | changes  # fmt: skip
        (self.root / PATH).parent.mkdir(parents=True, exist_ok=True)
        (self.root / PATH).write_text(json.dumps(c))
        return build.make_plan(self.gh, PATH, "", self.root)

    def by_hand(self, tag="v1.0.0"):
        return build.make_plan(self.gh, "", f"up/app@{tag}", self.root)

    def publish(self, plan, content="x", head="head"):
        """What the publish job does. Returns the action and the changes it made."""
        folder = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        for a in plan["archives"]:
            (folder / a["name"]).write_text(content)
        build.describe(plan, folder)
        self.gh.log = []
        return build.publish(self.gh, plan, folder, "watch/up/app/1.1.0", head, sleep=lambda s: None), self.gh.log

    # What to build

    def test_candidate_is_built_from_its_commit_without_asking_for_the_tag(self):
        self.gh.commit = MOVED
        plan = self.candidate()
        self.assertEqual((plan["commit"], plan["gap_tag"], self.gh.resolved), (COMMIT, "app-v1.1.0", 0))
        self.assertEqual(plan["archives"], [{"platform": "linux/amd64", "name": "app-1.1.0-linux.tar.gz"}])

    def test_by_hand_resolves_the_tag_once(self):
        self.assertEqual(self.by_hand()["commit"], COMMIT)
        self.assertEqual(self.gh.resolved, 1)

    def test_by_hand_is_refused_when_there_is_a_candidate(self):
        self.candidate()
        with self.assertRaisesRegex(ScanError, "candidate="):
            self.by_hand("v1.1.0")

    def test_bad_input(self):
        for candidate, release in [
            ("", ""), (PATH, "up/app@v1.0.0"), ("README.md", ""), ("", "up/app"), ("", "up/other@v1.0.0"),
            ("", "up/app@nope"), ("", "../../x@v1.0.0"), ("", "up/app@v1.0.0\nx"), ("", "up/app@v1.0.0;id"),
        ]:  # fmt: skip
            with self.assertRaises(ScanError, msg=(candidate, release)):
                build.make_plan(self.gh, candidate, release, self.root)

    def test_missing_build_script_or_runner(self):
        with mock.patch.object(build, "RUNNERS", {}), self.assertRaisesRegex(ScanError, "no runner"):
            self.by_hand()
        (self.root / "builds/up/app/build.sh").unlink()
        with self.assertRaisesRegex(ScanError, "build.sh is missing"):
            self.by_hand()

    def test_every_gap_platform_of_the_real_recipes_can_be_built(self):
        for recipe in ROOT.glob("pkgs/*/*/registry.yaml"):
            package = "/".join(recipe.parts[-3:-1])
            if recipe.with_name("vendor.toml").exists():
                continue  # its vendor builds every platform
            tag = "v9999.0.0"
            build.make_plan(self.gh, "", f"{package}@{tag}")

    # The archives

    def test_describe_wants_exactly_the_planned_archives(self):
        plan = self.by_hand()
        for names in ([], ["other.tar.gz"], [plan["archives"][0]["name"], "extra"]):
            folder = pathlib.Path(tempfile.mkdtemp(dir=self.root))
            for n in names:
                (folder / n).write_text("x")
            with self.assertRaises(ScanError):
                build.describe(plan, folder)

    # The release

    CREATED = ["draft", "+app-1.1.0-linux.tar.gz", "+SHA256SUMS", "+build.json", "go live"]
    CREATED_BY_HAND = [step.replace("1.1.0", "1.0.0") for step in CREATED]

    def test_first_build_goes_live_only_when_complete(self):
        self.assertEqual(self.publish(self.candidate()), ("create", self.CREATED))

    def scanned(self, content="x", **changes):
        """main's scan record of v1.0.0, whose gap archive held content."""
        digest = hashlib.sha256(content.encode()).hexdigest()
        return {
            "package": "up/app", "version": "1.0.0", "tag": "v1.0.0", "commit": COMMIT, "verdict": "passed",
            "archives": [
                {"platform": "linux/amd64", "name": "app-1.0.0-linux.tar.gz", "sha256": digest, "source": "gap-build"},
                {"platform": "darwin/arm64", "name": "app-v1.0.0-darwin.zip", "sha256": "0" * 64, "source": "upstream"},
            ],
        } | changes  # fmt: skip

    def test_missing_release_of_an_approved_version_takes_only_the_scanned_archives(self):
        self.gh.record = self.scanned()
        with self.assertRaisesRegex(ScanError, "isn't the one that was scanned"):
            self.publish(self.by_hand(), "y")
        self.assertEqual((self.gh.log, self.gh.releases), ([], []))
        self.assertEqual(self.publish(self.by_hand(), "x"), ("create", self.CREATED_BY_HAND))

    def test_approved_version_without_a_matching_scan_record_is_not_built(self):
        upstream_only = [a for a in self.scanned()["archives"] if a["source"] == "upstream"]
        for record in (
            None,
            self.scanned(commit=MOVED),
            self.scanned(verdict="blocked"),
            {"package": "up/app", "version": "1.0.0", "tag": "v1.0.0", "verdict": "unscanned"},
            self.scanned(archives=upstream_only),
        ):
            self.gh.record = record
            with self.assertRaises(ScanError):  # in the plan job, so nothing is built
                build.decide(self.gh, self.by_hand())
            with self.assertRaises(ScanError):
                self.publish(self.by_hand())
            self.assertEqual((self.gh.log, self.gh.releases), ([], []))

    def test_draft_of_a_failed_run_is_removed(self):
        self.gh.releases.append({"id": 5, "tag_name": "app-v1.1.0", "draft": True, "assets": []})
        self.assertEqual(self.publish(self.candidate())[1], ["delete release 5", *self.CREATED])

    def test_same_commit_again_changes_nothing(self):
        self.gh.record = self.scanned()
        for plan in (self.candidate(), self.by_hand()):
            self.publish(plan)
            self.assertEqual(self.publish(plan, "other bytes"), ("nothing", []))

    def test_moved_tag_replaces_everything_with_build_json_first_and_last(self):
        self.publish(self.candidate())
        plan = self.candidate(commit=MOVED)
        self.assertEqual(self.publish(plan, "y"), ("replace", [
            "-build.json", "-app-1.1.0-linux.tar.gz", "-SHA256SUMS",
            "+app-1.1.0-linux.tar.gz", "+SHA256SUMS", "+build.json"]))  # fmt: skip
        self.assertEqual(build.decide(self.gh, plan)[0], "nothing")

    def test_replacement_succeeds_while_downloads_are_still_the_old_files(self):
        self.publish(self.candidate())
        old = {a["name"]: a["browser_download_url"] for a in self.gh.releases[0]["assets"]}

        def upload(plan, files):
            self.gh.upload(plan, files)
            for a in self.gh.releases[0]["assets"]:
                a["browser_download_url"] = old[a["name"]]

        with mock.patch.object(build, "upload", upload):
            self.assertEqual(self.publish(self.candidate(commit=MOVED), "y")[0], "replace")

    def test_incomplete_upload_fails(self):
        with mock.patch.object(build, "upload", lambda plan, files: self.gh.upload(plan, files[:1])):
            with self.assertRaisesRegex(ScanError, "after the upload: SHA256SUMS, build.json"):
                self.publish(self.candidate())

    def test_damaged_release_is_replaced(self):
        for name in ("build.json", "SHA256SUMS", "app-1.1.0-linux.tar.gz"):
            self.publish(self.candidate())
            assets = self.gh.releases[0]["assets"]
            assets.remove(next(a for a in assets if a["name"] == name))
            self.assertEqual(self.publish(self.candidate())[0], "replace", name)

    def test_approved_release_is_never_changed(self):
        self.gh.record = self.scanned()
        self.publish(self.by_hand())
        self.gh.commit = MOVED
        with self.assertRaisesRegex(ScanError, "never changed"):
            self.publish(self.by_hand())
        self.assertEqual(self.gh.log, [])
        self.gh.commit = COMMIT
        self.gh.releases[0]["assets"].pop()  # no build.json
        with self.assertRaisesRegex(ScanError, "never changed"):
            self.publish(self.by_hand())
        self.assertEqual(self.gh.log, [])

    def test_yanked_version_is_not_built(self):
        with self.assertRaisesRegex(ScanError, "yanked"):
            build.decide(self.gh, self.by_hand("v0.9.0"))

    def test_older_run_does_not_overwrite_a_newer_candidate(self):
        for head in ("newer", None):  # pushed to, or deleted
            self.gh.head = head
            with self.assertRaisesRegex(ScanError, "moved on"):
                self.publish(self.candidate())
            self.assertEqual(self.gh.log, [])


if __name__ == "__main__":
    unittest.main()
