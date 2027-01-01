"""Tests for scan.py without network. Needs yq on PATH."""

import hashlib
import io
import json
import pathlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import allowlist  # noqa: E402
import scan  # noqa: E402

COMMIT, OLD_COMMIT = "a" * 40, "b" * 40
DIGEST = "1" * 64
GAP_RECIPE = ROOT / "scripts/tests/fixtures/girard-gap.yaml"
GAP_NAME = "girard-0.1.67-linux-aarch64.tar.gz"


def girard():
    return allowlist.package_of(allowlist.parse(GAP_RECIPE.read_text()))


def candidate(**changes):
    base = "https://github.com/uxsoft/girard-rs/releases/download/v0.1.67/"
    names = ("girard-0.1.67-linux-x86_64.tar.gz", "girard-0.1.67-macos-arm64.tar.gz", "SHA256SUMS")
    return {
        "schema": 1, "package": "uxsoft/girard-rs", "alias": "girard", "old_version": "0.1.66", "new_version": "0.1.67",
        "tag": "v0.1.67", "commit": COMMIT, "prerelease": False, "gap_platforms": ["linux/arm64"], "skipped_versions": [],
        "assets": [{"name": n, "size": 1, "digest": f"sha256:{DIGEST}", "url": base + n} for n in names],
    } | changes  # fmt: skip


def plan():
    return scan.make_plan(candidate(), girard(), "c" * 64)


def passing(plan):
    return [scan.result(i, "pass", "ok") for i in scan.expected_checks(plan)]


class AppImage(unittest.TestCase):
    def make_image(self, source, image):
        subprocess.run(["mksquashfs", source, image, "-quiet", "-no-progress", "-comp", "zstd"], check=True, capture_output=True)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = pathlib.Path(folder.name)
        self.a = {"platform": "linux/amd64", "format": "raw", "files": ["app"]}

    def appimage(self):
        """A program of 64 + 2 * 64 bytes, and then the file system."""
        source, image = self.dir / "source", self.dir / "image"
        (source / "bin").mkdir(parents=True)
        (source / "bin/app").write_bytes(b"\x7fELF program")
        (source / "bin/copy").write_bytes(b"\x7fELF program")
        (source / "AppRun").write_text("#!/bin/sh")
        (source / "link").symlink_to("/etc/passwd")
        self.make_image(source, image)
        header = bytearray(64 + 128)
        header[:11] = b"\x7fELF\x02\x01\x01\x00AI\x02"
        struct.pack_into("<Q", header, 0x28, 64)
        struct.pack_into("<HH", header, 0x3A, 64, 2)
        path = self.dir / "archive"
        path.write_bytes(header + image.read_bytes())
        return path

    def test_its_contents_are_unpacked(self):
        path = self.appimage()
        tree = scan.unpack({"package": "a/b"}, self.a, path, self.dir / "tree")
        self.assertEqual((tree / "app").read_bytes(), path.read_bytes())
        self.assertEqual((tree / "appimage/AppRun").read_text(), "#!/bin/sh")
        self.assertEqual(scan.appimage_programs(tree), ["appimage/bin/app"])
        with self.assertRaisesRegex(scan.ScanError, "is missing"):
            scan.inside(tree, "appimage/link")

    def test_limits(self):
        path = self.appimage()
        for limit in ("MAX_FILES", "MAX_TREE"):
            with mock.patch.object(scan, limit, 3), self.assertRaisesRegex(scan.ScanError, "size limit"):
                scan.unpack({"package": "a/b"}, self.a, path, self.dir / limit)

    def test_other_files_are_refused(self):
        path = self.dir / "archive"
        path.write_bytes(b"#!/bin/sh\n" + b"x" * 100)
        with self.assertRaisesRegex(scan.ScanError, "must be a Linux program"):
            scan.unpack({"package": "a/b"}, self.a, path, self.dir / "tree")
        path.write_bytes(b"\x7fELF" + b"x" * 100)
        with self.assertRaisesRegex(scan.ScanError, "not supported"):
            scan.unpack({"package": "a/b"}, self.a | {"files": ["app", "other"]}, path, self.dir / "tree")
        broken = self.appimage()
        broken.write_bytes(broken.read_bytes()[:192] + b"nope")
        with self.assertRaisesRegex(scan.ScanError, "no squashfs"):
            scan.unpack({"package": "a/b"}, self.a, broken, self.dir / "tree")


class DwarfsAppImage(AppImage):
    """The same with the other file system that AppImages use."""

    def make_image(self, source, image):
        subprocess.run(["mkdwarfs", "-i", source, "-o", image, "-l", "1"], check=True, capture_output=True)

    def test_the_real_contents_are_counted(self):
        path, info = self.appimage(), '{"inode_count": 1, "original_filesystem_size": 1}'
        run = scan.run

        def lying(*command, **kwargs):
            return mock.Mock(stdout=info) if command[0] == "dwarfsck" else run(*command, **kwargs)

        for limit in ("MAX_FILES", "MAX_TREE"):
            with mock.patch.object(scan, limit, 3), mock.patch.object(scan, "run", lying):
                with self.assertRaisesRegex(scan.ScanError, "size limit"):
                    scan.unpack({"package": "a/b"}, self.a, path, self.dir / limit)


class DiskImage(unittest.TestCase):
    def unpack(self, *folders):
        """What extract() returns when 7-Zip unpacks these folders, relative to its target."""
        with tempfile.TemporaryDirectory() as folder:
            target = pathlib.Path(folder) / "tree"

            def run(*command):
                if command[1] == "x":
                    for name in folders:
                        (target / name).mkdir(parents=True)
                return mock.Mock(stdout="Size = 1\n")

            with mock.patch.object(scan, "run", run):
                return scan.extract("image", "dmg", target).relative_to(target).as_posix()

    def test_where_the_app_is(self):
        self.assertEqual(self.unpack("My App/App.app", "My App/.background"), "My App")
        self.assertEqual(self.unpack("App.app/Contents", ".background"), ".")  # APFS

    def test_other_layouts_are_refused(self):
        with self.assertRaisesRegex(scan.ScanError, "exactly one volume"):
            self.unpack("one/App.app", "two")


class BareProgram(unittest.TestCase):
    def test_it_is_scanned_under_its_name_in_the_recipe(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "archive"
            path.write_bytes(b"\x7fELF" + b"x" * 100)
            a = {"platform": "linux/amd64", "format": "raw", "files": ["app"]}
            tree = scan.unpack({"package": "a/b"}, a, path, pathlib.Path(folder) / "tree")
            self.assertEqual([p.name for p in tree.rglob("*")], ["app"])
            self.assertEqual((tree / "app").read_bytes(), path.read_bytes())

    def test_several_commands_for_one_file(self):
        pkg = {
            "type": "github_release", "repo_owner": "a", "repo_name": "b", "asset": "app-linux", "format": "raw",
            "files": [{"name": "app"}, {"name": "one", "src": "app"}, {"name": "two", "src": "app"}],
        }  # fmt: skip
        a = scan.resolve_archive(pkg, "v1.0.0", "linux/amd64")
        self.assertEqual((a["program"], a["files"]), ("app", ["app"]))


class Verdict(unittest.TestCase):
    def verdict(self, checks):
        verdict, blockers = scan.verdict_of(checks, scan.expected_checks(plan()))
        return verdict, [b["id"] for b in blockers]

    def replace(self, id, status):
        return [scan.result(id, status, "x") if c["id"] == id else c for c in passing(plan())]

    def test_everything_green(self):
        self.assertEqual(self.verdict(passing(plan())), ("passed", []))

    def test_every_blocking_check_blocks_when_red_or_missing(self):
        blocking = [i for i in scan.expected_checks(plan()) if scan.is_blocking(i)]
        self.assertEqual(len(blocking), 1 + 3 * 6 + 4)
        for id in blocking:
            self.assertEqual(self.verdict(self.replace(id, "fail")), ("blocked", [id]))
            self.assertEqual(self.verdict([c for c in passing(plan()) if c["id"] != id]), ("blocked", [id]))

    def test_advisories_never_block(self):
        for id in scan.ADVISORY:
            self.assertEqual(self.verdict(self.replace(id, "fail")), ("passed", []))
            self.assertEqual(self.verdict([c for c in passing(plan()) if c["id"] != id]), ("passed", []))

    def test_a_check_cannot_be_reported_twice(self):
        with self.assertRaises(scan.ScanError):
            self.verdict([*passing(plan()), scan.result("gap-build", "pass", "x")])

    def test_acceptable(self):
        def vt(*engines):
            return scan.result("virustotal:linux/amd64", "fail", "x", [scan.finding("f", "m", engines=e) for e in engines])

        self.assertTrue(scan.acceptable(vt(1)))
        self.assertTrue(scan.acceptable(vt(2, 1)))
        self.assertFalse(scan.acceptable(vt(3)))
        self.assertFalse(scan.acceptable(vt(1, 3)))
        self.assertFalse(scan.acceptable(vt()))  # an error, such as a missing key
        self.assertFalse(scan.acceptable({**vt(1), "id": "clamav:linux/amd64"}))

    def test_failing_check_fails_closed(self):
        self.assertEqual(scan.attempt("clamav:x", lambda i: 1 / 0)["status"], "fail")
        self.assertEqual(scan.attempt("osv", lambda i: 1 / 0)["status"], "warn")


class Plan(unittest.TestCase):
    def test_a_recipe_resolves_to_its_assets(self):
        archives = {a["platform"]: a for a in plan()["archives"]}
        self.assertEqual(archives["linux/amd64"]["name"], "girard-0.1.67-linux-x86_64.tar.gz")
        self.assertEqual(archives["darwin/arm64"]["files"], ["girard-0.1.67-macos-arm64/Girard.app/Contents/MacOS/girard"])
        self.assertEqual(archives["linux/arm64"]["name"], GAP_NAME)
        self.assertEqual(archives["linux/arm64"]["source"], "gap-build")
        self.assertEqual(plan()["gap_tag"], "girard-rs-v0.1.67")

    def test_missing_asset_is_an_error_of_that_archive(self):
        c = candidate()
        c["assets"] = c["assets"][1:]
        errors = [a["error"] for a in scan.make_plan(c, girard(), "")["archives"]]
        self.assertIn("didn't publish girard-0.1.67-linux-x86_64.tar.gz", errors[0])
        self.assertEqual(errors[1:], [None, None])

    def test_unknown_template(self):
        for template in ("{{.Nope}}", "{{title .OS}}", "{{if .X}}"):
            with self.assertRaises(scan.ScanError):
                scan.render(template, {"OS": "linux"})

    def test_load_candidate_refuses_what_does_not_fit(self):
        good = "candidates/uxsoft/girard-rs/0.1.67.json"
        cases = [
            ("candidates/uxsoft/girard-rs/../../x.json", {}),
            ("README.md", {}),
            (good, {"package": "tobi/disktree"}),
            (good, {"new_version": "0.1.68"}),
            (good, {"tag": "v0.1.68"}),
            (good, {"commit": "--upload-pack=x"}),
            (good, {"gap_platforms": []}),
            (good, {"assets": [{"name": "x", "url": "https://github.com/evil/x/releases/download/v1/x"}]}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            for package, recipe in {"uxsoft/girard-rs": GAP_RECIPE, "tobi/disktree": ROOT / "pkgs/tobi/disktree/registry.yaml"}.items():
                (root / "pkgs" / package).mkdir(parents=True)
                (root / "pkgs" / package / "registry.yaml").write_text(recipe.read_text())
            file = root / good
            file.parent.mkdir(parents=True)
            file.write_text(json.dumps(candidate()))
            self.assertEqual(scan.load_candidate(good, root)[0]["tag"], "v0.1.67")
            for path, changes in cases:
                file.write_text(json.dumps(candidate(**changes)))
                with self.assertRaises(scan.ScanError, msg=changes or path):
                    scan.load_candidate(path, root)

    def test_untrusted_text_stays_on_one_line(self):
        r = scan.result("x", "fail", "a\n::set-output name=x::y\r\x1b[31m\u202e")
        self.assertNotRegex(r["summary"], r"[\n\r\x1b\u202e]")
        with tempfile.NamedTemporaryFile() as f, mock.patch.dict("os.environ", {"GITHUB_OUTPUT": f.name}):
            scan.output(results=[{"message": "x\nok=true"}])
            self.assertEqual(pathlib.Path(f.name).read_text().count("\n"), 1)


def gap_release(commit=COMMIT, name=GAP_NAME, sha=DIGEST, asset_sha=DIGEST):
    build = {
        "schema": 1, "package": "uxsoft/girard-rs", "version": "0.1.67", "commit": commit,
        "archives": [{"platform": "linux/arm64", "name": name, "sha256": sha}],
    }  # fmt: skip
    raw = json.dumps(build).encode()
    assets = [
        {"name": GAP_NAME, "digest": f"sha256:{asset_sha}", "browser_download_url": "archive"},
        {"name": "build.json", "digest": "sha256:" + hashlib.sha256(raw).hexdigest(), "browser_download_url": raw},
    ]
    return {"assets": assets}


class FakeGitHub:
    """Answers with the next release each time it is asked, and stays on the last."""

    def __init__(self, releases, runs=()):
        self.releases, self.runs = list(releases), list(runs)

    def get(self, path, ok_missing=False):
        source = self.runs if "/actions/" in path else self.releases
        value = source.pop(0) if len(source) > 1 else (source[0] if source else None)
        return {"workflow_runs": [value] if value else []} if source is self.runs else value


class Provenance(unittest.TestCase):
    """What GitHub attests about upstream's files. Immutable releases get an attestation by
    themselves, which "gh attestation verify" doesn't accept."""

    def setUp(self):
        self.commands = []

    def check(self, build=False, release=False, refused=False, signatures=()):
        def get(path, ok_missing=False):
            self.assertTrue(path.startswith(f"/repos/a/b/attestations/sha256:{'e' * 64}"))
            found = build if path.endswith("?predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1") else build or release
            return {"attestations": [{}]} if found else None

        def run(*command, **_):
            self.commands.append(command)
            if refused:
                raise scan.ScanError("gh failed (1)")

        plan = {"package": "a/b", "tag": "v1.0.0", "signatures": {name: "https://github.com/x" for name in signatures}}
        a = {"source": "upstream", "name": "b.tar.gz", "checksum_url": None}
        with mock.patch.object(scan, "run", run):
            return scan.attempt("provenance:x", scan.check_provenance, mock.Mock(get=get), a, plan, pathlib.Path("archive"), "e" * 64)

    def test_build_provenance_passes(self):
        self.assertEqual(self.check(build=True, release=True)["status"], "pass")
        self.assertEqual(self.commands, [("gh", "attestation", "verify", pathlib.Path("archive"), "--repo", "a/b")])

    def test_refused_build_provenance_blocks_whatever_the_release_says(self):
        self.assertEqual(self.check(build=True, release=True, refused=True)["status"], "fail")
        self.assertEqual([c[:3] for c in self.commands], [("gh", "attestation", "verify")])

    def test_a_release_attestation_is_verified_but_only_warns(self):
        found = self.check(release=True)
        self.assertEqual((found["status"], found["summary"]), ("warn", scan.RELEASE_ONLY))
        self.assertEqual(self.commands, [("gh", "release", "verify-asset", "v1.0.0", pathlib.Path("archive"), "--repo", "a/b")])

    def test_a_refused_release_attestation_blocks(self):
        self.assertEqual(self.check(release=True, refused=True)["status"], "fail")

    def test_a_release_attestation_keeps_unknown_signatures_visible(self):
        found = self.check(release=True, signatures=["b.tar.gz.asc"])
        self.assertEqual((found["status"], [f["id"] for f in found["findings"]]), ("warn", ["b.tar.gz.asc"]))

    def test_no_attestation_warns(self):
        self.assertEqual(self.check()["summary"], "upstream publishes no attestation or signature")
        self.assertEqual(self.commands, [])


class GapBuild(unittest.TestCase):
    def wait(self, releases, runs=(), has_build=True):
        self.slept = 0

        def sleep(seconds):
            self.slept += seconds

        with mock.patch.object(scan, "fetch_small", side_effect=lambda url: url):
            return scan.wait_for_gap(FakeGitHub(releases, runs), plan(), "head", has_build, sleep, lambda: self.slept)

    def fails(self, text, *args, **kwargs):
        with self.assertRaisesRegex(scan.ScanError, text):
            self.wait(*args, **kwargs)

    def test_ready(self):
        self.assertEqual(self.wait([gap_release()]), {"linux/arm64": DIGEST})
        self.assertEqual(self.slept, 0)

    def test_after_a_tag_move_it_waits_for_the_new_build(self):
        # The old build, then build.yml has deleted build.json, then the new build.
        between = {"assets": gap_release()["assets"][:1]}
        self.assertEqual(self.wait([gap_release(OLD_COMMIT), between, gap_release()]), {"linux/arm64": DIGEST})
        self.assertEqual(self.slept, 2 * scan.GAP_POLL)

    def test_the_previous_build_never_passes(self):
        self.fails(f"was built from {OLD_COMMIT}.* after 90 minutes", [gap_release(OLD_COMMIT)])
        self.fails("no build.yml", [gap_release(OLD_COMMIT)], has_build=False)
        self.assertEqual(self.slept, 0)

    def test_failed_build_stops_the_wait(self):
        run = {"status": "completed", "conclusion": "failure", "html_url": "u"}
        self.fails("ended with failure", [None], [run])
        self.fails("although build.yml succeeded", [None], [run | {"conclusion": "success"}])

    def test_release_that_contradicts_build_json(self):
        self.fails("doesn't match its digest", [gap_release(asset_sha="2" * 64)])
        self.fails("name different files", [gap_release(name="other.tar.gz")])


class Files(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = pathlib.Path(folder.name)

    def tar(self, *members):
        path = self.dir / "a.tar.gz"
        with tarfile.open(path, "w:gz") as tar:
            for name, link in members:
                info = tarfile.TarInfo(name)
                if link:
                    info.type, info.linkname = tarfile.SYMTYPE, link
                    tar.addfile(info)
                else:
                    info.size = 1
                    tar.addfile(info, io.BytesIO(b"x"))
        return path

    def test_archives_cannot_write_or_link_outside(self):
        for i, member in enumerate([("../evil", None), ("evil", "/etc/passwd"), ("evil", "../../x")]):
            with self.assertRaises(tarfile.FilterError):
                scan.extract(self.tar(member), "tar.gz", self.dir / str(i))
        self.assertFalse((self.dir / "evil").exists())

    def zip(self, *members):
        path = self.dir / "a.zip"
        with zipfile.ZipFile(path, "w") as z:
            for name, link in members:
                info = zipfile.ZipInfo(name)
                info.external_attr = (0o120777 if link else 0o100644) << 16
                z.writestr(info, link or "x")
        return path

    def test_zip_with_the_links_of_a_macos_framework(self):
        tree = scan.extract(self.zip(
            ("F/Lib", "Versions/Current/Lib"), ("F/Versions/Current", "A"), ("F/Versions/A/Lib", None),
        ), "zip", self.dir / "t")  # fmt: skip
        self.assertEqual((tree / "F/Lib").read_text(), "x")

    def test_zips_cannot_write_or_link_outside(self):
        cases = [
            [("../evil", None)], [("/evil", None)], [("a", "/etc/passwd")], [("a", "../../x")],
            [("a", "b/.."), ("b", "a/../..")], [("d/l", ".."), ("d/m", "l/../x")], [("a", ".."), ("a/evil", None)],
        ]  # fmt: skip
        for i, members in enumerate(cases):
            with self.assertRaises((scan.ScanError, OSError, RuntimeError), msg=members):
                scan.extract(self.zip(*members), "zip", self.dir / str(i))
        self.assertFalse((self.dir / "evil").exists())

    def test_size_limits(self):
        with mock.patch.object(scan, "MAX_FILES", 1), self.assertRaisesRegex(scan.ScanError, "size limit"):
            scan.extract(self.tar(("a", None), ("b", None)), "tar.gz", self.dir / "t")

    def test_checksum_files(self):
        self.assertEqual(scan.checksum_in(f"{'2' * 64}  other\n{DIGEST} *dist/app.zip\n", "app.zip"), DIGEST)
        self.assertEqual(scan.checksum_in(DIGEST + "\n", "app.zip"), DIGEST)
        self.assertIsNone(scan.checksum_in(f"{DIGEST}  other\n", "app.zip"))
        self.assertIsNone(scan.checksum_in("", "app.zip"))

    def test_wrong_or_missing_checksum(self):
        a = {"checksum_url": "u", "checksum_name": "SUMS", "name": "app.zip", "sha256": None}
        with mock.patch.object(scan, "fetch_small", return_value=f"{'2' * 64}  app.zip".encode()):
            with self.assertRaisesRegex(scan.ScanError, "but the file is"):
                scan.check_checksum("checksum:x", a, DIGEST)
        with self.assertRaisesRegex(scan.ScanError, "no sha256 checksum"):
            scan.check_checksum("checksum:x", a | {"checksum_url": None}, DIGEST)

    def test_exec_is_rewritten(self):
        text = "[Desktop Entry]\nTryExec=app\nExec=app --x %U\n[Desktop Action a]\nExec=\"my app\" new\nName=Exec=app\n"
        out = scan.render_desktop(text, "/opt/app")
        self.assertEqual(out.count("/opt/app"), 3)
        self.assertIn("Exec=/opt/app --x %U\n", out)
        self.assertIn("Exec=/opt/app new\n", out)

    def test_a_package_without_reel_toml_is_a_command_line_program(self):
        root, tree = self.dir / "root", self.dir / "tree"
        (root / "pkgs/o/cli").mkdir(parents=True)
        tree.mkdir()
        a = {"platform": "linux/amd64", "files": ["cli"]}
        with mock.patch.object(scan, "ROOT", root):
            self.assertEqual(scan.version_args(scan.read_sidecar("o/cli")), ["--version"])
            with self.assertRaisesRegex(scan.ScanError, "missing from the archive"):
                scan.check_files("files:x", {"package": "o/cli"}, a, tree, self.dir)
            (tree / "cli").write_text("x")
            self.assertEqual(scan.check_files("files:x", {"package": "o/cli"}, a, tree, self.dir)["status"], "pass")

    def test_version_args_of_an_app(self):
        self.assertEqual(scan.version_args({"app_id": "x"}), [])
        self.assertEqual(scan.version_args({"app_id": "x", "scan": {"version_args": ["--help"]}}), ["--help"])


class FakeVirusTotal(scan.VirusTotal):
    def __init__(self, *replies):
        super().__init__("key", sleep=lambda s: None)
        self.replies, self.calls = list(replies), []

    def _curl(self, args, big):
        self.calls.append(args)
        status, body = self.replies.pop(0)
        return status, json.dumps(body)


def report(**stats):
    results = {"Engine": {"category": "malicious", "result": "Trojan"}} if stats.get("malicious") else {}
    return 200, {"data": {"attributes": {"last_analysis_stats": stats, "last_analysis_results": results}}}


class VirusTotal(unittest.TestCase):
    def check(self, *replies):
        self.vt = FakeVirusTotal(*replies)
        with tempfile.NamedTemporaryFile() as f:
            return scan.attempt("virustotal:x", scan.check_virustotal, self.vt, [("app", pathlib.Path(f.name), DIGEST)])

    def test_verdicts(self):
        self.assertEqual(self.check(report(undetected=60))["status"], "pass")
        self.assertEqual(self.check(report(undetected=60, suspicious=1))["status"], "warn")
        one = self.check(report(undetected=60, malicious=1))
        self.assertEqual((one["status"], scan.acceptable(one)), ("fail", True))
        many = self.check(report(undetected=60, malicious=3))
        self.assertEqual((many["status"], scan.acceptable(many)), ("fail", False))

    def test_unknown_file_is_uploaded(self):
        done = (200, {"data": {"attributes": {"status": "completed"}}})
        # VirusTotal needs a moment before it knows the analysis it just started.
        r = self.check((404, {}), (200, {"data": {"id": "an=="}}), (404, {}), done, report(undetected=60))
        self.assertEqual(r["status"], "pass")
        self.assertIn("filename=sample", self.vt.calls[1][1])

    def test_waits_when_rate_limited(self):
        self.assertEqual(self.check((429, {}), report(undetected=60))["status"], "pass")

    def test_errors_block_and_cannot_be_accepted(self):
        for replies in [[(401, {})], [(429, {})] * 8, [report(timeout=5)] ]:
            r = self.check(*replies)
            self.assertEqual((r["status"], scan.acceptable(r)), ("fail", False))
        self.assertEqual(scan.attempt("virustotal:x", scan.check_virustotal, None, [])["status"], "fail")


class Record(unittest.TestCase):
    def test_an_app_can_need_a_newer_ubuntu(self):
        def systems(ubuntu):
            return [leg["system"] for leg in scan.smoke_legs({"ubuntu": ubuntu, "archives": [{"platform": "linux/amd64"}]})]

        self.assertEqual(systems(scan.ubuntu_of({"scan": {"ubuntu": "24.04"}})), ["ubuntu:24.04", "archlinux:latest"])
        for sidecar in (None, {}, {"scan": {"version_args": ["--version"]}}):
            self.assertEqual(systems(scan.ubuntu_of(sidecar)), ["ubuntu:22.04", "archlinux:latest"])

    def test_smoke_outcome_comes_from_the_jobs(self):
        jobs = [{"name": "smoke linux/amd64 ubuntu:22.04", "conclusion": "success", "html_url": "u"},
                {"name": "smoke linux/amd64 archlinux:latest", "conclusion": "failure", "html_url": "u"}]  # fmt: skip
        statuses = [r["status"] for r in scan.smoke_results(plan(), jobs)]
        self.assertEqual(statuses, ["pass", "fail", "fail", "fail"])

    def test_missing_runner_is_told_apart_from_a_cancelled_test(self):
        job = {"name": "smoke darwin/arm64 macos-15", "conclusion": "cancelled", "html_url": "u"}
        summaries = [scan.smoke_results(plan(), [job | {"runner_name": n}])[-1]["summary"] for n in ("", "mac-1")]
        self.assertEqual(summaries, [f"{scan.NO_RUNNER}: u", "cancelled: u"])

    def test_record_fills_in_what_did_not_run(self):
        checks = [c for c in passing(plan()) if not c["id"].startswith("clamav")]
        record = scan.make_record(plan(), checks, {"linux/amd64": DIGEST}, {}, scan.utc_now())
        self.assertEqual(record["verdict"], "blocked")
        self.assertEqual({c["id"] for c in record["checks"]}, set(scan.expected_checks(plan())))
        self.assertEqual([a["sha256"] for a in record["archives"]], [DIGEST, None, None])

    def test_the_sample_matches_the_code(self):
        info = {"id": 1, "attempt": 1, "url": "https://github.com/uxsoft/reel-registry/actions/runs/1", "head_sha": "d" * 40}
        digests = {a["platform"]: DIGEST for a in plan()["archives"]}
        record = scan.make_record(plan(), passing(plan()), digests, info, "2026-12-01T00:00:00Z")
        self.assertEqual(json.loads((ROOT / "schema/tests/scan.json").read_text()), record)


if __name__ == "__main__":
    unittest.main()
