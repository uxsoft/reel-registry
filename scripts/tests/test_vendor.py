"""Tests for apps that their vendor publishes outside GitHub: vendor.py, and what the other
scripts do with its releases. Without network. Needs yq, gpg and dpkg-deb on PATH.

fixtures/vendor is the recipe of such an app, with an apt index signed by a throwaway key.
"""

import copy
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import allowlist  # noqa: E402
import approve  # noqa: E402
import scan  # noqa: E402
import vendor  # noqa: E402
import watch  # noqa: E402

REPO = scan.REPO
FIXTURE = ROOT / "scripts/tests/fixtures/vendor"
RECIPE = (FIXTURE / "registry.yaml").read_text()
NOW = 1796083200  # 2026-12-01
BUILD, COMMIT = "2" * 40, "a" * 40
MAC_ZIP = b"zip"
MAC_SHA = hashlib.sha256(MAC_ZIP).hexdigest()
TAG = "app-1.10.0"
RELEASE = "https://vendor.example/apt/dists/stable/Release"


def mac_url(version, build=BUILD):
    return f"https://vendor.example/mac/{version}/App-{build}.zip"


def squirrel(*versions):
    return json.dumps({"releases": [{"version": v, "updateTo": {"url": mac_url(v)}} for v in versions]}).encode()


def package():
    return allowlist.package_of(allowlist.parse(RECIPE))


def recipe():
    return watch.parse_recipe(package(), {}, REPO)


class Case(unittest.TestCase):
    def setUp(self):
        self.files = {
            RELEASE: (FIXTURE / "Release").read_bytes(),
            RELEASE + ".gpg": (FIXTURE / "Release.gpg").read_bytes(),
            "https://vendor.example/apt/dists/stable/main/binary-amd64/Packages": (FIXTURE / "Packages").read_bytes(),
            "https://vendor.example/mac/RELEASES.json": squirrel("1.2.0", "1.10.0", "2.0.0"),
            mac_url("1.10.0"): MAC_ZIP,
        }

        def download(url, path, limit):
            path.write_bytes(self.files[url])

        for patcher in (mock.patch.object(vendor, "download", download), mock.patch.object(vendor.time, "time", lambda: NOW)):
            patcher.start()
            self.addCleanup(patcher.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = pathlib.Path(folder.name)
        self.root = self.dir / "root"
        shutil.copytree(FIXTURE, self.root / "pkgs/acme.example/app")


class Apt(Case):
    def setUp(self):
        super().setUp()
        self.source = vendor.read_vendor(FIXTURE)

    def refused(self, text):
        with self.assertRaisesRegex(watch.WatchError, text):
            vendor.apt_files(self.source)

    def test_files_of_the_package(self):
        files = vendor.apt_files(self.source)
        self.assertEqual(sorted(files), ["1.0.0", "1.10.0", "1.2.0"])  # not another package or architecture
        self.assertEqual(files["1.10.0"]["url"], "https://vendor.example/apt/pool/main/a/app/app_1.10.0_amd64.deb")
        self.assertEqual(files["1.10.0"]["sha256"], "c" * 64)

    def test_another_key_is_refused(self):
        self.files[RELEASE + ".gpg"] = (FIXTURE / "Release.other-key.gpg").read_bytes()
        self.refused("isn't signed by")
        self.files[RELEASE + ".gpg"] = b""
        self.refused("isn't signed by")

    def test_a_known_key_that_is_not_the_pinned_one_is_refused(self):
        self.source.apt["fingerprint"] = "0" * 40
        self.refused("isn't signed by")

    def test_a_changed_index_is_refused(self):
        name = "https://vendor.example/apt/dists/stable/main/binary-amd64/Packages"
        self.files[name] = self.files[name].replace(b"c" * 64, b"f" * 64)
        self.refused("doesn't match its signed sha256")

    def test_a_changed_release_file_is_refused(self):
        self.files[RELEASE] += b" "
        self.refused("isn't signed by")

    def test_an_old_index_is_refused(self):
        with mock.patch.object(vendor.time, "time", lambda: NOW + 60 * 86400):
            self.refused("signature ended")


class MacOS(Case):
    def urls(self, kind, raw):
        source = vendor.read_vendor(FIXTURE)
        source.macos["kind"] = kind
        self.files["https://vendor.example/mac/RELEASES.json"] = raw
        return vendor.macos_urls(source)

    def test_sparkle(self):
        item = (
            "<item><title>x</title><sparkle:shortVersionString>{0}</sparkle:shortVersionString>"
            '<enclosure url="https://vendor.example/mac/App-{0}.zip" />'
            '<sparkle:deltas><enclosure url="https://vendor.example/mac/x.delta" /></sparkle:deltas></item>'
        )
        ns = 'xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle"'
        raw = f"<rss {ns}><channel>{item.format('1.1.0')}{item.format('1.0.0')}</channel></rss>".encode()
        self.assertEqual(self.urls("sparkle", raw), {v: f"https://vendor.example/mac/App-{v}.zip" for v in ("1.1.0", "1.0.0")})

    def test_other_servers_are_refused(self):
        for url in ("https://evil.example/App.zip", "http://vendor.example/App.zip", "https://vendor.example/a b.zip"):
            raw = json.dumps({"releases": [{"version": "1.0.0", "updateTo": {"url": url}}]}).encode()
            with self.assertRaisesRegex(watch.WatchError, "unexpected address", msg=url):
                self.urls("squirrel", raw)

    def test_vars(self):
        source = vendor.read_vendor(FIXTURE)
        self.assertEqual(vendor.template_vars(source, mac_url("1.0.0")), {"macos_build": BUILD})
        with self.assertRaisesRegex(watch.WatchError, "has no macos_build"):
            vendor.template_vars(source, "https://vendor.example/mac/App-latest.zip")


class FakeGitHub:
    def __init__(self):
        self.writes, self.releases, self.uploads, self.sha = [], {}, {}, COMMIT

    def get(self, path, ok_missing=False, conditional=False):
        if "/git/ref/tags/" in path:
            return {"object": {"type": "commit", "sha": self.sha}}
        return self.releases.get(path.rsplit("/", 1)[1])

    def pages(self, path):
        return [{"id": 1, "draft": True, "tag_name": TAG}, {"id": 2, "draft": True, "tag_name": "x"}]

    def request(self, method, path, body=None):
        self.writes.append((method, path.removeprefix(f"/repos/{REPO}/releases"), body))
        return {"id": 9}

    def asset(self, url):
        return self.uploads[url]


class Publish(Case):
    def setUp(self):
        super().setUp()
        self.gh, self.logs = FakeGitHub(), []

        def upload(repo, tag, files):
            self.gh.uploads |= {f.name: f.read_bytes() for f in files}

        patcher = mock.patch.object(vendor, "upload", upload)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_vendor(self, **kwargs):
        failed = vendor.run(self.root, self.gh, REPO, log=self.logs.append, **kwargs)
        return failed, self.logs[-1]

    def test_the_newest_version_on_both_platforms_is_released(self):
        self.assertEqual(self.run_vendor(), (False, f"acme.example/app: released {TAG}"))
        self.assertEqual(self.gh.uploads["SHA256SUMS"].decode(), f"{'c' * 64}  app_1.10.0_amd64.deb\n{MAC_SHA}  App-{BUILD}.zip\n")
        doc = json.loads(self.gh.uploads["vendor.json"])
        self.assertEqual((doc["package"], doc["version"], doc["vars"]), ("acme.example/app", "1.10.0", {"macos_build": BUILD}))
        self.assertEqual([w[:2] for w in self.gh.writes], [("DELETE", "/1"), ("POST", ""), ("PATCH", "/9")])
        self.assertTrue(self.gh.writes[1][2]["draft"])
        self.assertEqual(self.gh.writes[2][2], {"draft": False, "make_latest": "false"})

    def test_nothing_to_do(self):
        self.gh.releases[TAG] = {}
        self.assertIn("already released", self.run_vendor()[1])
        self.files["https://vendor.example/mac/RELEASES.json"] = squirrel("1.0.0", "2.0.0")
        self.assertIn("no new version", self.run_vendor()[1])
        self.assertEqual(self.gh.writes, [])

    def test_a_dry_run_changes_nothing(self):
        self.assertIn(f"would release {TAG}", self.run_vendor(dry_run=True)[1])
        self.assertEqual(self.gh.writes, [])

    def test_a_yanked_version_is_not_released_again(self):
        path = self.root / "pkgs/acme.example/app/registry.yaml"
        path.write_text(allowlist.yank(allowlist.add(RECIPE, TAG, {"macos_build": BUILD}), TAG))
        self.files[mac_url("1.2.0")] = MAC_ZIP
        self.assertIn("released app-1.2.0", self.run_vendor()[1])  # the next older one

    def test_one_failure_is_reported(self):
        self.files["https://vendor.example/mac/RELEASES.json"] = b"{}"
        self.assertTrue(self.run_vendor()[0])
        self.assertFalse(vendor.run(self.root, self.gh, REPO, only="other/app"))


def vendor_json():
    files = [
        {"platform": "linux/amd64", "name": "app_1.10.0_amd64.deb", "sha256": "c" * 64, "size": 5,
         "url": "https://vendor.example/apt/pool/main/a/app/app_1.10.0_amd64.deb"},
        {"platform": "darwin/arm64", "name": f"App-{BUILD}.zip", "sha256": MAC_SHA, "size": 3, "url": mac_url("1.10.0")},
    ]  # fmt: skip
    return {"schema": 1, "package": "acme.example/app", "version": "1.10.0", "vars": {"macos_build": BUILD}, "files": files}


def vendor_release(gh, doc):
    base = f"https://github.com/{REPO}/releases/download/{TAG}/"
    contents = {"SHA256SUMS": vendor.sums(doc["files"]).encode(), "vendor.json": json.dumps(doc).encode()}
    gh.uploads |= {base + name: raw for name, raw in contents.items()}
    assets = [
        {"name": n, "size": len(r), "digest": f"sha256:{hashlib.sha256(r).hexdigest()}", "browser_download_url": base + n}
        for n, r in contents.items()
    ]
    return {"tag_name": TAG, "draft": False, "prerelease": False, "published_at": "2026-12-01T00:00:00Z", "assets": assets}


def candidate():
    gh = FakeGitHub()
    release = vendor_release(gh, vendor_json())
    newer = watch.candidate_releases(recipe(), [release])
    return watch.build_candidate(recipe(), newer, newer[0], COMMIT, watch.vendor_of(gh, recipe(), release))


class Watch(unittest.TestCase):
    def test_the_recipe(self):
        self.assertEqual((recipe().package, recipe().repo, recipe().approved.text), ("acme.example/app", REPO, "1.0.0"))
        with self.assertRaisesRegex(watch.WatchError, "must be the upstream repo"):
            watch.parse_recipe(package() | {"repo_name": "elsewhere"}, {}, REPO)
        for name in ("app", "a/b/c", "../app"):
            with self.assertRaisesRegex(watch.WatchError, "invalid name"):
                watch.parse_recipe(package() | {"name": name}, {}, REPO)

    def test_the_sample_matches_the_code(self):
        self.assertEqual(json.loads((ROOT / "schema/tests/candidate-vendor.json").read_text()), candidate())

    def test_pull_request_text(self):
        body = watch.body_of(candidate(), "x")
        self.assertIn("https://vendor.example/apt/pool/main/a/app/app_1.10.0_amd64.deb", body)
        self.assertNotIn("https://github.com/acme.example", body)

    def test_a_release_that_does_not_fit_is_refused(self):
        gh = FakeGitHub()
        good = vendor_release(gh, vendor_json())
        self.assertEqual(watch.vendor_of(gh, recipe(), good)["version"], "1.10.0")
        with self.assertRaisesRegex(watch.WatchError, "has no vendor.json"):
            watch.vendor_of(gh, recipe(), good | {"assets": good["assets"][:1]})
        with self.assertRaisesRegex(watch.WatchError, "is for acme.example/app 1.2.0"):
            watch.vendor_of(gh, recipe(), vendor_release(gh, vendor_json() | {"version": "1.2.0"}))
        with self.assertRaisesRegex(watch.WatchError, "GitHub's digest"):
            watch.vendor_of(gh, recipe(), good)  # the upload was replaced above


class AllowList(unittest.TestCase):
    def test_each_tag_gets_its_own_values(self):
        entry = (
            f'      - version_constraint: Version in ["{TAG}"]\n        vars:\n'
            f'          - name: macos_build\n            default: "{BUILD}"\n'
        )
        text = allowlist.add(RECIPE, TAG, {"macos_build": BUILD})
        self.assertEqual(text, RECIPE.replace("      # Why there", entry + "      # Why there"))
        self.assertEqual(allowlist.add(text, TAG, {"macos_build": BUILD}), text)
        self.assertEqual(watch.parse_recipe(allowlist.package_of(allowlist.parse(text)), {}, REPO).approved.text, "1.10.0")

    def test_values_must_fit_the_recipe(self):
        for values in (None, {"other": "x"}, {"macos_build": 'x"\n'}, {"macos_build": "x", "other": "x"}):
            with self.assertRaisesRegex(allowlist.AllowListError, "needs values", msg=values):
                allowlist.add(RECIPE, TAG, values)

    def test_yank_removes_the_entry(self):
        text = allowlist.yank(allowlist.add(RECIPE, TAG, {"macos_build": BUILD}), TAG)
        message = f'"app {TAG} was yanked by reel-registry: see scans/acme.example/app/1.10.0.json"'
        entry = f'      - version_constraint: Version == "{TAG}"\n        error_message: {message}\n'
        self.assertEqual(text, RECIPE.replace("      # Why there", entry + "      # Why there"))
        last = allowlist.package_of(allowlist.parse(allowlist.yank(text, "app-1.0.0")))
        self.assertEqual((allowlist.all_approved(last), sorted(allowlist.yanked(last))), ([], ["app-1.0.0", TAG]))


class Scan(Case):
    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(scan, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def plan(self, c=None):
        return scan.make_plan(c or candidate(), package(), "c" * 64)

    def test_plan(self):
        plan = self.plan()
        self.assertEqual([a["url"] for a in plan["archives"]], [f["url"] for f in vendor_json()["files"]])
        self.assertEqual([a["sha256"] for a in plan["archives"]], ["c" * 64, MAC_SHA])
        self.assertEqual({(a["source"], a["error"]) for a in plan["archives"]}, {("vendor", None)})
        self.assertEqual({a["checksum_url"].rsplit("/", 1)[1] for a in plan["archives"]}, {"SHA256SUMS"})

    def test_an_address_the_recipe_does_not_expect_is_an_error(self):
        c = candidate()
        c["vendor"]["files"][0]["url"] = "https://evil.example/app_1.10.0_amd64.deb"
        c["vendor"]["vars"]["macos_build"] = "3" * 40
        for a in self.plan(c)["archives"]:
            self.assertIn("the recipe expects https://vendor.example/", a["error"])

    def test_load_candidate(self):
        path = "candidates/acme.example/app/1.10.0.json"
        file = self.root / path
        file.parent.mkdir(parents=True)

        def load(c):
            file.write_text(json.dumps(c))
            return scan.load_candidate(path, self.root)[0]

        self.assertEqual(load(candidate())["package"], "acme.example/app")
        without = candidate()
        del without["vendor"]
        with self.assertRaisesRegex(scan.ScanError, "vendor.toml"):
            load(without)
        (self.root / "pkgs/acme.example/app/vendor.toml").unlink()
        with self.assertRaisesRegex(scan.ScanError, "vendor.toml"):
            load(candidate())

    def test_provenance_is_the_signed_index(self):
        plan = self.plan()
        linux, mac = plan["archives"]

        def status(a, digest, version="1.10.0"):
            return scan.attempt("provenance:x", scan.check_provenance, None, a, plan | {"version": version}, None, digest)["status"]

        self.assertEqual(status(linux, "c" * 64), "pass")
        self.assertEqual(status(linux, "d" * 64), "fail")
        self.assertEqual(status(linux, "c" * 64, "1.11.0"), "warn")  # only the newest version may be listed
        self.assertEqual(status(mac, MAC_SHA), "warn")

    def deb(self):
        tree, path = self.dir / "package", self.dir / "app.deb"
        for name, text in {"DEBIAN/control": "Package: app\nVersion: 1.10.0\nArchitecture: amd64\nMaintainer: x\nDescription: x\n",
                           "usr/lib/app/app": "program", "usr/share/applications/app.desktop": "[Desktop Entry]\nExec=app %U\n"}.items():  # fmt: skip
            (tree / name).parent.mkdir(parents=True, exist_ok=True)
            (tree / name).write_text(text)
        (tree / "usr/bin").mkdir()
        (tree / "usr/bin/app").symlink_to("../lib/app/app")
        subprocess.run(["dpkg-deb", "--root-owner-group", "-b", str(tree), str(path)], check=True, capture_output=True)
        return path

    def test_a_deb_is_unpacked_the_way_reel_does_it(self):
        plan = self.plan()
        tree = scan.unpack(plan, plan["archives"][0], self.deb(), self.dir / "tree")
        self.assertEqual(scan.inside(tree, "app").read_text(), "program")
        with mock.patch.object(scan, "run") as run:
            r = scan.check_files("files:linux/amd64", plan, plan["archives"][0], tree, self.dir)
        self.assertEqual((r["status"], run.call_args[0][0]), ("pass", "desktop-file-validate"))
        with self.assertRaisesRegex(scan.ScanError, "dpkg-deb failed"):
            scan.unpack(plan, plan["archives"][0], FIXTURE / "Packages", self.dir / "tree2")

    def test_the_command_of_a_macos_app(self):
        plan, tree = self.plan(), self.dir / "tree"
        mac = plan["archives"][1]
        (tree / "App.app/Contents/MacOS").mkdir(parents=True)
        (tree / "App.app/Contents/Info.plist").write_text("")

        def check(a):
            return scan.attempt("files:x", scan.check_files, plan, a, tree, self.dir)["status"]

        self.assertEqual(check(mac), "fail")
        (tree / "App.app/Contents/MacOS/App").write_text("")
        self.assertEqual(check(mac), "pass")
        with (mock.patch.object(scan, "fetch_archive", return_value=(self.deb(), "0" * 64)),
              mock.patch.object(scan, "unpack", return_value=tree),
              mock.patch.object(scan, "check_virustotal", side_effect=lambda check_id, vt, files: files)):  # fmt: skip
            (self.dir / "work/0").mkdir(parents=True)
            files = scan.scan_virustotal(plan | {"archives": [mac]}, None, self.dir / "work")[0]
        self.assertEqual(files[1][0], "App.app/Contents/MacOS/App")
        self.assertEqual(check(mac | {"files": ["App.app/Contents/MacOS/App"]}), "fail")

    def test_big_archives_are_split_the_same_way_each_time(self):
        tree = self.dir / "tree"
        (tree / "sub").mkdir(parents=True)
        for name, size in {"a": 600, "b": 600, "sub/c": 300, "sub/d": 5}.items():
            (tree / name).write_bytes(name[-1].encode() * size)
        (tree / "link").symlink_to("a")
        digests, names = [], []
        for n in range(2):
            folder = self.dir / str(n)
            folder.mkdir()
            parts = scan.split(tree, folder, limit=1000)
            digests.append([scan.sha256_file(p) for p in parts])
        self.assertEqual(digests[0], digests[1])
        for p in parts:
            with zipfile.ZipFile(p) as z:
                names.append(z.namelist())
        self.assertEqual(names, [["a"], ["b", "sub/c", "sub/d"]])
        with self.assertRaisesRegex(scan.ScanError, "too big for VirusTotal"):
            scan.split(tree, self.dir, limit=10)

    def test_closed_source_only_warns(self):
        self.assertEqual({(r["status"], r["summary"]) for r in scan.scan_source(self.plan(), self.dir)}, {("warn", scan.CLOSED_SOURCE)})


class Approve(unittest.TestCase):
    def setUp(self):
        self.plan = scan.make_plan(candidate(), package(), "c" * 64)
        checks = [scan.result(i, "pass", "ok") for i in scan.expected_checks(self.plan)]
        info = {"id": 1, "attempt": 1, "url": "https://github.com/uxsoft/reel-registry/actions/runs/1", "head_sha": "d" * 40}
        digests = {f["platform"]: f["sha256"] for f in vendor_json()["files"]}
        self.record = scan.make_record(self.plan, checks, digests, info, "2026-12-01T00:00:00Z")
        self.gh = FakeGitHub()
        self.gh.releases[TAG] = vendor_release(self.gh, vendor_json())

    def test_the_sample_matches_the_code(self):
        self.assertEqual(json.loads((ROOT / "schema/tests/scan-vendor.json").read_text()), self.record)

    def test_judged_with_the_recipe_and_the_values(self):
        self.assertEqual(approve.judge(self.record, package()).blockers, [])
        self.record["vars"]["macos_build"] = "3" * 40
        with self.assertRaisesRegex(scan.ScanError, "the recipe changed"):
            approve.judge(self.record, package())

    def test_values_must_be_the_candidates(self):
        raw = json.dumps(candidate()).encode()
        self.record["run"]["candidate_sha256"] = hashlib.sha256(raw).hexdigest()
        approve.check_candidate(raw, self.record)
        del self.record["vars"]
        with self.assertRaisesRegex(scan.ScanError, "template variables"):
            approve.check_candidate(raw, self.record)

    def test_changes_since_the_scan(self):
        def problem():
            return [b["summary"] for b in approve.changed_since(self.gh, self.record)]

        self.assertEqual(problem(), [])
        changed = copy.deepcopy(vendor_json())
        changed["files"][0]["sha256"] = "d" * 64
        self.gh.releases[TAG] = vendor_release(self.gh, changed)
        self.assertEqual(problem(), ["SHA256SUMS doesn't hold exactly the scanned files"])
        self.gh.releases = {}
        self.assertEqual(problem(), ["SHA256SUMS is gone from its release"])
        self.gh.sha = "b" * 40
        self.assertEqual(problem(), [f"the tag {TAG} was moved since the scan"])


GITHUB = {
    "repo": "acme/app",
    "team_id": "ABCDE12345",
    "assets": {
        "linux/amd64": {"var": "linux_file", "pattern": r"App_ubu(ntu)?24-v[0-9.]+-[0-9]+\.AppImage"},
        "darwin/arm64": {"var": "macos_file", "pattern": r"App_mac-v[0-9.]+-[0-9]+\.dmg"},
    },
}


def upstream(version, *names, **changes):
    base = f"https://github.com/acme/app/releases/download/v{version}/"
    assets = [{"name": n, "size": 1, "digest": f"sha256:{'e' * 64}", "browser_download_url": base + n} for n in names]
    return {"tag_name": f"v{version}", "draft": False, "prerelease": False, "assets": assets} | changes


def both(version):
    return f"App_ubu24-v{version}-1.AppImage", f"App_mac-v{version}-2.dmg"


class GitHubReleases(unittest.TestCase):
    def find(self, *releases):
        return vendor.github_release(mock.Mock(pages=lambda path: releases), recipe(), GITHUB)

    def test_the_newest_complete_release(self):
        old, new = "02.09.02.62", "02.09.02.65"
        version, files, values = self.find(
            upstream("02.10.00.01", *both("02.10.00.01"), prerelease=True),
            upstream("02.09.03.01", both("02.09.03.01")[0]),  # the macOS file is still missing
            upstream(new, "App_ubuntu24-v02.09.02.65-9.AppImage", "App_ubu22-v1-1.AppImage", both(new)[1]),
            upstream(old, *both(old)),
        )
        self.assertEqual(version.text, new)
        self.assertEqual(values, {"linux_file": "App_ubuntu24-v02.09.02.65-9.AppImage", "macos_file": both(new)[1]})
        self.assertEqual([(f["platform"], f["sha256"]) for f in files], [("linux/amd64", "e" * 64), ("darwin/arm64", "e" * 64)])
        self.assertIsNone(self.find(upstream("0.9.0", *both("0.9.0"))))  # 1.0.0 is approved

    def test_what_is_refused(self):
        twice = upstream("2.0.0", *both("2.0.0"), "App_mac-v2.0.0-3.dmg")
        no_digest, elsewhere = upstream("2.0.0", *both("2.0.0")), upstream("2.0.0", *both("2.0.0"))
        no_digest["assets"][0]["digest"] = None
        elsewhere["assets"][1]["browser_download_url"] = "https://github.com/evil/app/releases/download/v2.0.0/x.dmg"
        for release, text in ((twice, "several files"), (no_digest, "no sha256"), (elsewhere, "unexpected file")):
            with self.assertRaisesRegex(watch.WatchError, text):
                self.find(release)

    def test_provenance(self):
        release = upstream("1.10.0", *both("1.10.0"))
        a = {"platform": "linux/amd64", "url": release["assets"][0]["browser_download_url"]}

        def status(release, digest="e" * 64):
            gh = mock.Mock(get=lambda path, ok_missing: None if "/attestations/" in path else release)
            return scan.attempt("provenance:x", scan.github_provenance, gh, GITHUB, a, {"version": "1.10.0"}, None, digest)["status"]

        self.assertEqual(status(release), "warn")
        self.assertEqual(status(release, "d" * 64), "fail")
        self.assertEqual(status(None), "fail")

    def test_provenance_of_an_immutable_release(self):
        release = upstream("1.10.0", *both("1.10.0"))
        a = {"platform": "linux/amd64", "url": release["assets"][0]["browser_download_url"]}

        def check(**run):
            def get(path, ok_missing):
                if "/attestations/" not in path:
                    return release
                return None if "predicate_type=" in path else {"attestations": [{}]}

            with mock.patch.object(scan, "run", **run) as ran:
                found = scan.attempt("provenance:x", scan.github_provenance, mock.Mock(get=get), GITHUB, a, {"version": "1.10.0"}, "file", "e" * 64)
            ran.assert_called_once_with("gh", "release", "verify-asset", "v1.10.0", "file", "--repo", GITHUB["repo"])
            return found

        self.assertEqual(check()["summary"], scan.RELEASE_ONLY)
        self.assertEqual(check(side_effect=scan.ScanError("refused"))["status"], "fail")


class LinuxFromGitHub(Publish):
    """The Linux file is in a GitHub release, and the macOS one comes from the vendor's feed."""

    def setUp(self):
        super().setUp()
        folder = self.root / "pkgs/acme.example/app"
        shutil.copyfile(ROOT / "schema/tests/vendor-github-linux.toml", folder / "vendor.toml")
        self.source = vendor.read_vendor(folder)
        self.feed("1.2.0", "1.10.0", "2.0.0")
        self.files["https://vendor.example/1.10.0/App.dmg"] = MAC_ZIP
        self.upstream = [self.linux(v) for v in ("3.0.0", "1.10.0", "1.2.0")]
        self.gh.pages = lambda path: self.upstream if "acme/app-linux" in path else []

    def linux(self, version, **changes):
        release = upstream(version, f"App-{version}-x86_64.AppImage", "App.zsync", **changes)
        for a in release["assets"]:
            a["browser_download_url"] = a["browser_download_url"].replace("acme/app/", "acme/app-linux/")
        return release

    def feed(self, *versions, host="vendor.example"):
        ns = 'xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle"'
        items = "".join(
            f"<item><sparkle:shortVersionString>{v}</sparkle:shortVersionString>"
            f'<enclosure url="https://{host}/{v}/App.dmg" /></item>'
            for v in versions
        )
        self.files["https://vendor.example/appcast.xml"] = f"<rss {ns}><channel>{items}</channel></rss>".encode()

    def test_the_newest_version_on_both_platforms_is_released(self):
        self.assertEqual(self.run_vendor(), (False, f"acme.example/app: released {TAG}"))
        doc = json.loads(self.gh.uploads["vendor.json"])
        self.assertEqual((doc["version"], doc["vars"]), ("1.10.0", {}))
        self.assertEqual(
            [(f["platform"], f["name"], f["sha256"]) for f in doc["files"]],
            [("linux/amd64", "App-1.10.0-x86_64.AppImage", "e" * 64), ("darwin/arm64", "App.dmg", MAC_SHA)],
        )

    def test_nothing_to_do(self):
        self.gh.releases[TAG] = {}
        self.assertIn("already released", self.run_vendor()[1])
        self.feed("2.0.0")  # Linux doesn't have it yet
        self.assertIn("no new version", self.run_vendor()[1])
        self.assertEqual(self.gh.writes, [])

    def test_a_yanked_version_is_not_released_again(self):
        path = self.root / "pkgs/acme.example/app/registry.yaml"
        path.write_text(allowlist.yank(allowlist.add(RECIPE, TAG, {"macos_build": BUILD}), TAG))
        self.assertIn("would release app-1.2.0", self.run_vendor(dry_run=True)[1])

    def test_one_failure_is_reported(self):
        self.feed("1.10.0", host="evil.example")
        self.assertTrue(self.run_vendor()[0])

    def test_the_team_and_provenance(self):
        self.assertEqual(self.source.team_id, "ABCDE12345")
        release = self.linux("1.10.0")
        gh = mock.Mock(get=lambda path, ok_missing: None if "/attestations/" in path else release)
        plan = {"package": "acme.example/app", "version": "1.10.0"}

        def status(platform, url, digest):
            a = {"platform": platform, "url": url}
            with mock.patch.object(scan.vendor, "read_vendor", lambda folder: self.source):
                return scan.attempt("provenance:x", scan.vendor_provenance, gh, a, plan, None, digest)

        url = release["assets"][0]["browser_download_url"]
        self.assertIn("matches GitHub's digest", status("linux/amd64", url, "e" * 64)["summary"])
        self.assertEqual(status("linux/amd64", url, "d" * 64)["status"], "fail")
        self.assertIn("Apple's signature", status("darwin/arm64", "https://vendor.example/1.10.0/App.dmg", MAC_SHA)["summary"])


class RealRecipes(unittest.TestCase):
    def test_keys_have_the_pinned_fingerprint(self):
        for path in [*ROOT.glob("pkgs/*/*/vendor.toml"), FIXTURE / "vendor.toml"]:
            source = vendor.read_vendor(path.parent)
            if source.apt is None:
                continue
            with tempfile.TemporaryDirectory() as home:
                out = subprocess.run(
                    ["gpg", "--homedir", home, "--batch", "--no-autostart", "--with-colons", "--show-keys", str(path.parent / source.apt["key"])],
                    check=True, capture_output=True, text=True,
                ).stdout  # fmt: skip
            primary = next(line.split(":")[9] for line in out.splitlines() if line.startswith("fpr:"))
            self.assertEqual(primary, source.apt["fingerprint"], path)


if __name__ == "__main__":
    unittest.main()
