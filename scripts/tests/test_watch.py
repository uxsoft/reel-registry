"""Tests for watch.py against an in-memory GitHub. Needs yq on PATH.

Run: python3 -m unittest discover -s scripts/tests
"""

import base64
import copy
import hashlib
import json
import pathlib
import re
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import watch  # noqa: E402

REPO = "uxsoft/reel-registry"
GOLDEN = ROOT / "schema/tests/candidate.json"
RECIPE = """packages:
  - type: github_release
    repo_owner: {owner}
    repo_name: {repo}
    aliases: [{{name: {repo}}}]
    supported_envs: [linux/amd64, linux/arm64, darwin/arm64]
    asset: x.tar.gz
{extra}    version_constraint: {constraint}
"""
GAP = """    overrides:
      - goos: linux
        goarch: arm64
        type: http
        url: https://github.com/uxsoft/reel-registry/releases/download/app-v{{trimV .Version}}/x.tar.gz
"""


APPROVED_WITH_YANK = """Version in ["v0.9.0", "v1.0.0"]
    version_overrides:
      - version_constraint: Version == "v1.4.0"
        error_message: yanked
      - version_constraint: "true"
        error_message: not scanned"""


def sha(n):
    return f"{n:040x}"


def release(tag, prerelease=False, draft=False, assets=("app.tar.gz",)):
    return {
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "published_at": "2026-12-01T00:00:00Z",
        "assets": [
            {
                "name": name,
                "size": 10,
                "digest": "sha256:" + "a" * 64,
                "state": "uploaded",
                "download_count": 5,
                "browser_download_url": f"https://github.com/up/app/releases/download/{tag}/{name}",
            }
            for name in assets
        ],
    }


class FakeGitHub(watch.GitHub):
    """Answers at the HTTP level, so request() with its caching and limits is covered."""

    def __init__(self, cache=None, workflows=("lint.yml", "scan.yml", "build.yml"), token="token"):
        super().__init__(token, cache)
        self.releases = {}  # package -> [release]
        self.tags = {}  # (package, tag) -> git object
        self.annotated = {}  # sha -> git object
        self.commits = {sha(1): {"message": "base", "tree": {"sha": "t1"}}}
        self.trees = {"t1": {}}
        self.workflow_files = {sha(1): set(workflows)}
        self.refs = {"main": sha(1)}
        self.prs, self.comments, self.dispatches, self.writes = [], [], [], []
        self.rate_remaining = 5000
        self.replies = []  # forced replies, used first
        self.next_id = 1000

    def add(self, package, *releases):
        self.releases[package] = list(releases)
        for i, r in enumerate(releases):
            self.tags.setdefault((package, r["tag_name"]), {"type": "commit", "sha": sha(100 + i)})

    def new_id(self):
        self.next_id += 1
        return self.next_id

    def _send(self, method, url, data, headers):
        if self.replies:
            return self.replies.pop(0)
        self.rate_remaining -= 1
        parsed = urllib.parse.urlsplit(url)
        path = urllib.parse.unquote(parsed.path)
        query = dict(urllib.parse.parse_qsl(parsed.query))
        body = json.loads(data) if data else None
        if method != "GET":
            self.writes.append((method, path))
        status, result = self.route(method, path, query, body)
        raw = b"" if result is None else json.dumps(result).encode()
        # As observed on api.github.com: the ETag depends on the Authorization header.
        seen = f"{headers['Accept']}:{headers['Authorization']}:".encode()
        etag = f'"{hashlib.sha256(seen + raw).hexdigest()}"'
        reply = {"X-RateLimit-Remaining": str(self.rate_remaining), "ETag": etag}
        if status == 200 and headers.get("If-None-Match") == etag:
            return 304, reply, b""
        return status, reply, raw

    def resolve(self, ref):
        return self.refs.get(ref, ref)

    def route(self, method, path, query, body):
        ours = f"/repos/{REPO}"
        if m := re.fullmatch(r"/repos/([^/]+/[^/]+)/releases", path):
            return (200, self.releases[m[1]]) if m[1] in self.releases else (404, {"message": "Not Found"})
        if (m := re.fullmatch(r"/repos/([^/]+/[^/]+)/git/ref/tags/(.+)", path)) and (m[1], m[2]) in self.tags:
            return 200, {"object": self.tags[m[1], m[2]]}
        if m := re.fullmatch(r"/repos/[^/]+/[^/]+/git/tags/(\w+)", path):
            return 200, {"object": self.annotated[m[1]]}
        assert path.startswith(ours), path
        path = path[len(ours):]
        if path == "":
            return 200, {"default_branch": "main"}
        if m := re.fullmatch(r"/git/ref/heads/(.+)", path):
            return (200, {"object": {"sha": self.refs[m[1]]}}) if m[1] in self.refs else (404, {})
        if m := re.fullmatch(r"/git/commits/(\w+)", path):
            return 200, self.commits[m[1]]
        if path == "/git/trees":
            tree = f"t{self.new_id()}"
            entry = body["tree"][0]
            self.trees[tree] = {**self.trees[body["base_tree"]], entry["path"]: entry["content"]}
            return 201, {"sha": tree}
        if path == "/git/commits":
            commit = sha(self.new_id())
            self.commits[commit] = {"message": body["message"], "tree": {"sha": body["tree"]}}
            self.workflow_files[commit] = self.workflow_files[body["parents"][0]]
            return 201, {"sha": commit}
        if path == "/git/refs":
            self.refs[body["ref"].removeprefix("refs/heads/")] = body["sha"]
            return 201, {}
        if m := re.fullmatch(r"/git/refs/heads/(.+)", path):
            if method == "DELETE":
                del self.refs[m[1]]
                return 204, None
            self.refs[m[1]] = body["sha"]
            return 200, {}
        if path == "/contents/.github/workflows":
            return 200, [{"name": n} for n in sorted(self.workflow_files[self.resolve(query["ref"])])]
        if m := re.fullmatch(r"/contents/(.+)", path):
            tree = self.trees[self.commits[self.resolve(query["ref"])]["tree"]["sha"]]
            if m[1] not in tree:
                return 404, {}
            return 200, {"content": base64.encodebytes(tree[m[1]].encode()).decode()}
        if path == "/pulls" and method == "GET":
            prs = [p for p in self.prs if query["state"] in ("all", p["state"])]
            for p in prs:
                p["head"]["sha"] = self.refs.get(p["head"]["ref"], p["head"]["sha"])
            if "head" in query:
                prs = [p for p in prs if f"{p['head']['repo']['full_name'].split('/')[0]}:{p['head']['ref']}" == query["head"]]
            return 200, prs
        if path == "/pulls":
            return 201, self.open_pr(body["head"], body["title"], body["body"])
        if m := re.fullmatch(r"/pulls/(\d+)", path):
            self.prs[int(m[1]) - 1].update(body)
            return 200, {}
        if m := re.fullmatch(r"/issues/(\d+)/labels", path):
            self.prs[int(m[1]) - 1]["labels"] += [{"name": n} for n in body["labels"]]
            return 200, []
        if m := re.fullmatch(r"/issues/(\d+)/labels/(\w+)", path):
            pr = self.prs[int(m[1]) - 1]
            pr["labels"] = [label for label in pr["labels"] if label["name"] != m[2]]
            return 200, []
        if (m := re.fullmatch(r"/issues/(\d+)/comments", path)) and method == "GET":
            return 200, [{"body": b} for n, b in self.comments if n == int(m[1])]
        if m := re.fullmatch(r"/issues/(\d+)/comments", path):
            self.comments.append((int(m[1]), body["body"]))
            return 201, {}
        if m := re.fullmatch(r"/actions/workflows/([\w.]+)/runs", path):
            runs = [d for d in self.dispatches if d["workflow"] == m[1] and d["sha"] == query["head_sha"]]
            # GitHub's own pull_request run, waiting for approval.
            waiting = 1 if m[1] == "lint.yml" and query.get("event") != "workflow_dispatch" else 0
            return 200, {"total_count": len(runs) + waiting}
        if m := re.fullmatch(r"/actions/workflows/([\w.]+)/dispatches", path):
            self.dispatches.append({"workflow": m[1], "sha": self.refs[body["ref"]], **body})
            return 204, None
        raise AssertionError(f"unexpected {method} {path}")

    def open_pr(self, branch, title="t", body="", repo=REPO):
        pr = {
            "number": len(self.prs) + 1,
            "state": "open",
            "title": title,
            "body": body,
            "labels": [],
            "head": {"ref": branch, "sha": self.refs.get(branch, sha(1)), "repo": {"full_name": repo}},
        }
        self.prs.append(pr)
        return copy.deepcopy(pr)


class WatchTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.gh = FakeGitHub()
        self.logs = []
        self.recipe("app")
        self.gh.add("up/app", release("v1.1.0"), release("v1.0.0"))

    def recipe(self, repo, constraint='Version in ["v1.0.0"]', extra="", sidecar=None):
        folder = self.root / "pkgs/up" / repo
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "registry.yaml").write_text(
            RECIPE.format(owner="up", repo=repo, constraint=constraint, extra=extra)
        )
        if sidecar:
            (folder / "reel.toml").write_text(sidecar)

    def run_watch(self, **kwargs):
        return watch.run(self.root, self.gh, REPO, log=self.logs.append, **kwargs)

    def candidate(self, version="1.1.0", repo="app"):
        head = self.gh.refs[f"watch/up/{repo}/{version}"]
        tree = self.gh.trees[self.gh.commits[head]["tree"]["sha"]]
        return json.loads(tree[f"candidates/up/{repo}/{version}.json"])

    def open(self):
        return [p["title"] for p in self.gh.prs if p["state"] == "open"]

    # Versions

    def test_semver_order(self):
        tags = ["v1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "v1.0.0", "1.9.0", "1.10.0"]
        self.assertEqual(sorted(reversed(tags), key=lambda t: watch.parse_version(t).key), tags)

    def test_rejects_tags_that_are_not_semver(self):
        for tag in ("nightly", "v1.2", "v01.2.3", "1.2.3`x`", "1.2.3/../x", "1.2.3\n", "cli-1.2.3", "1.2.3.4-rc", "1.2.3.4.5", "v1.2.3-" + "a" * 100):
            self.assertIsNone(watch.parse_version(tag), tag)
        self.assertEqual(watch.parse_version("cli-v1.2.3", "cli-").text, "1.2.3")

    def test_four_numbers(self):
        tags = ["v02.08.04.57", "v02.09.02.9", "v02.09.02.65", "2.9.3", "v02.10.00.01"]
        self.assertEqual(sorted(reversed(tags), key=lambda t: watch.parse_version(t).key), tags)
        self.assertEqual(watch.parse_version("app-02.09.02.65", "app-").text, "02.09.02.65")

    def test_backport_is_not_the_latest(self):
        self.gh.add("up/app", release("v0.9.9"), release("v1.2.0"), release("v1.1.0"))
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.0.0 → 1.2.0"])

    def test_yanked_draft_and_prerelease_are_ignored(self):
        self.recipe("app", APPROVED_WITH_YANK)
        self.gh.add(
            "up/app",
            release("v1.5.0", draft=True),
            release("v1.4.0"),
            release("v1.3.0", prerelease=True),
            release("v1.2.0-rc.1"),
            release("v1.1.0"),
        )
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.0.0 → 1.1.0"])

    def test_prerelease_opt_in(self):
        self.recipe("app", sidecar='app_id = "x"\n[watch]\nprerelease = true\n')
        self.gh.add("up/app", release("v1.2.0-rc.1"), release("v1.1.0"))
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.0.0 → 1.2.0-rc.1"])
        self.assertTrue(self.candidate("1.2.0-rc.1")["prerelease"])

    def test_approved_prerelease(self):
        self.recipe("app", 'Version in ["v1.0.0", "v1.1.0-rc.1"]')
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.1.0-rc.1 → 1.1.0"])

    def test_old_constraint_form_is_refused(self):
        for constraint in ('semver("<= 1.0.0")', 'Version in ["v1.0.0"] || true', 'Version in ["latest"]', "Version in []"):
            self.recipe("app", constraint)
            self.assertTrue(self.run_watch()[1], constraint)
        self.assertEqual(self.gh.writes, [])

    def test_yanking_the_last_version_proposes_an_older_one(self):
        self.recipe("app", APPROVED_WITH_YANK.replace('["v0.9.0", "v1.0.0"]', "[]"))
        self.gh.add("up/app", release("v1.4.0"), release("v1.0.0"))
        self.run_watch()
        self.assertEqual(self.open(), ["app none → 1.0.0"])
        self.assertIsNone(self.candidate("1.0.0")["old_version"])

    def test_nothing_left_after_yanking_the_last_version(self):
        self.recipe("app", APPROVED_WITH_YANK.replace('["v0.9.0", "v1.0.0"]', "[]"))
        self.gh.add("up/app", release("v1.4.0"))
        self.assertEqual(self.run_watch(), ([("up/app", "every version is yanked, nothing to propose")], False))

    def test_skipped_versions(self):
        self.gh.add("up/app", *(release(t) for t in ("v1.3.0", "v1.2.0", "v1.2.0-rc.1", "v1.0.0", "v0.9.0")))
        self.run_watch()
        self.assertEqual(self.candidate("1.3.0")["skipped_versions"], ["v1.2.0-rc.1", "v1.2.0"])

    # Recipes

    def test_gap_platforms_of_the_real_recipes(self):
        expected = {
            "madonchik123/SteamInRust": ["linux/amd64"],
            "tobi/disktree": [],
            "uxsoft/girard-rs": [],
        }
        for package, gaps in expected.items():
            pkg = watch.load_yaml(ROOT / "pkgs" / package / "registry.yaml")["packages"][0]
            self.assertEqual(watch.parse_recipe(pkg, {}, REPO).gap_platforms, gaps, package)

    def test_every_recipe_in_the_registry_is_understood(self):
        for path in ROOT.glob("pkgs/**/registry.yaml"):
            for pkg in watch.load_yaml(path)["packages"]:
                watch.parse_recipe(pkg, {}, REPO)

    def test_first_matching_override_wins(self):
        ours = f"https://github.com/{REPO}/releases/download/x"
        pkg = {"type": "github_release", "overrides": [{"goos": "linux", "format": "zip"}, {"type": "http", "url": ours}]}
        self.assertEqual(watch.gap_platforms(pkg, REPO), ["darwin/arm64"])

    def test_broken_app_does_not_stop_the_others(self):
        self.recipe("aaa")  # upstream answers 404
        self.recipe("bbb", constraint='"true"')
        results, failed = self.run_watch()
        self.assertTrue(failed)
        self.assertEqual([r[1].split(":")[0] for r in results[:1] + results[2:]], ["failed", "failed"])
        self.assertEqual(self.open(), ["app 1.0.0 → 1.1.0"])

    def test_unknown_package_filter_fails(self):
        self.assertTrue(self.run_watch(only="up/nope")[1])

    # The PR

    def test_opens_one_pr_and_a_rerun_changes_nothing(self):
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.0.0 → 1.1.0"])
        self.assertEqual(self.gh.prs[0]["labels"], [{"name": "version-bump"}])
        self.assertEqual(self.candidate()["commit"], sha(100))
        self.assertEqual([d["workflow"] for d in self.gh.dispatches], ["lint.yml", "scan.yml"])
        self.assertEqual(self.gh.dispatches[0]["inputs"], {})
        self.assertEqual(self.gh.dispatches[1]["inputs"], {"candidate": "candidates/up/app/1.1.0.json"})
        self.gh.writes.clear()
        self.gh.releases["up/app"][0]["assets"][0]["download_count"] += 1
        self.assertFalse(self.run_watch()[1])
        self.assertEqual(self.gh.writes, [])

    def test_up_to_date_writes_nothing(self):
        self.gh.add("up/app", release("v1.0.0"))
        self.assertEqual(self.run_watch(), ([("up/app", "up to date at 1.0.0")], False))
        self.assertEqual(self.gh.writes, [])

    def test_dry_run_writes_nothing(self):
        self.assertIn("would open", self.run_watch(dry_run=True)[0][0][1])
        self.assertEqual(self.gh.writes, [])

    def test_only_the_candidate_file_changes(self):
        self.run_watch()
        head = self.gh.refs["watch/up/app/1.1.0"]
        self.assertEqual(list(self.gh.trees[self.gh.commits[head]["tree"]["sha"]]), ["candidates/up/app/1.1.0.json"])

    def test_recovers_when_the_pr_was_never_created(self):
        self.run_watch()
        self.gh.prs.clear()
        head = self.gh.refs["watch/up/app/1.1.0"]
        self.run_watch()
        self.assertEqual(len(self.open()), 1)
        self.assertEqual(self.gh.refs["watch/up/app/1.1.0"], head)

    def test_new_assets_update_the_pr(self):
        self.run_watch()
        self.gh.releases["up/app"][0]["assets"] = release("v1.1.0", assets=("a", "b"))["assets"]
        self.run_watch()
        self.assertEqual(len(self.gh.prs), 1)
        self.assertEqual([a["name"] for a in self.candidate()["assets"]], ["a", "b"])
        self.assertIn("`b`", self.gh.prs[0]["body"])
        self.assertEqual(self.gh.comments, [])
        # New commit, so the checks run again.
        self.assertEqual([d["workflow"] for d in self.gh.dispatches], ["lint.yml", "scan.yml"] * 2)

    def test_moved_tag_is_reported(self):
        self.run_watch()
        self.gh.tags["up/app", "v1.1.0"] = {"type": "commit", "sha": sha(777)}
        self.run_watch()
        self.assertEqual(self.candidate()["commit"], sha(777))
        self.assertEqual(len(self.gh.comments), 1)
        self.assertIn(sha(100), self.gh.comments[0][1])
        self.assertIn(sha(777), self.gh.comments[0][1])

    def test_branch_with_other_commits_is_left_alone(self):
        self.run_watch()
        self.gh.commits["approve"] = {"message": "raise allow-list", "tree": {"sha": "t1"}}
        self.gh.refs["watch/up/app/1.1.0"] = "approve"
        self.gh.releases["up/app"][0]["assets"] = []
        self.gh.writes.clear()
        self.run_watch()
        self.assertEqual(self.gh.writes, [])

    def test_closed_or_merged_pr_is_not_reopened(self):
        self.run_watch()
        self.gh.prs[0]["state"] = "closed"
        del self.gh.refs["watch/up/app/1.1.0"]
        self.gh.writes.clear()
        self.assertIn("#1 is closed", self.run_watch()[0][0][1])
        self.gh.prs[0]["merged_at"] = "2026-12-01T00:00:00Z"
        self.assertIn("#1 is merged", self.run_watch()[0][0][1])
        self.assertEqual(self.gh.writes, [])

    def test_newer_version_supersedes_only_our_older_pr(self):
        self.run_watch()
        self.gh.open_pr("watch/up/app/1.0.5", repo="fork/reel-registry")
        self.gh.open_pr("watch/up/app2/1.0.5")
        self.gh.open_pr("feature")
        self.gh.add("up/app", release("v1.2.0"), release("v1.1.0"))
        self.run_watch()
        self.assertEqual([p["state"] for p in self.gh.prs], ["closed", "open", "open", "open", "open"])
        self.assertEqual(self.gh.comments, [(1, "Superseded by #5.")])
        self.assertIn({"name": "superseded"}, self.gh.prs[0]["labels"])
        self.assertNotIn("watch/up/app/1.1.0", self.gh.refs)

    def test_rejected_version_falls_back_to_the_superseded_one(self):
        self.run_watch()
        self.gh.add("up/app", release("v1.2.0"), release("v1.1.0"))
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.0.0 → 1.2.0"])
        self.gh.prs[1]["state"] = "closed"  # by a maintainer
        self.assertIn("1.2.0 skipped, #2 is closed", self.run_watch()[0][0][1])
        self.assertEqual(self.open(), ["app 1.0.0 → 1.1.0"])
        self.assertEqual(len(self.gh.prs), 3)
        self.gh.writes.clear()
        self.run_watch()
        self.assertEqual(self.gh.writes, [])
        self.gh.prs[2]["state"] = "closed"
        self.assertIn("up to date", self.run_watch()[0][0][1])
        self.assertEqual(self.open(), [])

    def test_withdrawn_release_falls_back(self):
        self.run_watch()
        self.gh.add("up/app", release("v1.2.0"), release("v1.1.0"))
        self.run_watch()
        self.gh.add("up/app", release("v1.1.0"))
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.0.0 → 1.1.0"])
        self.assertIn("isn't proposed any more", self.gh.comments[-1][1])
        # Published again: offered again, because nobody rejected it.
        self.gh.add("up/app", release("v1.2.0"), release("v1.1.0"))
        self.run_watch()
        self.assertEqual(self.open(), ["app 1.0.0 → 1.2.0"])

    def test_only_release_withdrawn_closes_its_pr(self):
        self.run_watch()
        self.gh.add("up/app", release("v1.0.0"))
        self.run_watch()
        self.assertEqual(self.open(), [])

    def test_superseded_pr_with_other_commits_stays_open(self):
        self.run_watch()
        self.gh.commits["fix"] = {"message": "fix the recipe", "tree": {"sha": "t1"}}
        self.gh.refs["watch/up/app/1.1.0"] = "fix"
        self.gh.add("up/app", release("v1.2.0"), release("v1.1.0"))
        self.run_watch()
        self.assertEqual(len(self.open()), 2)
        self.assertEqual(self.gh.refs["watch/up/app/1.1.0"], "fix")
        self.assertEqual(len(self.gh.comments), 1)
        self.gh.writes.clear()
        self.run_watch()
        self.assertEqual(self.gh.writes, [])

    def test_reopened_pr_can_be_rejected_again(self):
        self.run_watch()
        self.gh.prs[0]["labels"].append({"name": "superseded"})
        self.run_watch()
        self.assertEqual(self.gh.prs[0]["labels"], [{"name": "version-bump"}])

    # Dispatch

    def test_gap_recipe_starts_build(self):
        self.recipe("app", extra=GAP)
        self.run_watch()
        self.assertEqual([d["workflow"] for d in self.gh.dispatches], ["lint.yml", "scan.yml", "build.yml"])
        self.assertEqual(self.candidate()["gap_platforms"], ["linux/arm64"])

    def test_workflow_added_later_is_started(self):
        self.gh.workflow_files[sha(1)] = {"lint.yml"}
        self.run_watch()
        self.assertEqual([d["workflow"] for d in self.gh.dispatches], ["lint.yml"])
        self.assertTrue(any("scan.yml isn't on main" in line for line in self.logs))
        self.gh.commits[sha(2)] = {"message": "add scan", "tree": {"sha": "t1"}}
        self.gh.workflow_files[sha(2)] = {"lint.yml", "scan.yml"}
        self.gh.refs["main"] = sha(2)
        self.run_watch()
        self.assertEqual([d["workflow"] for d in self.gh.dispatches], ["lint.yml", "lint.yml", "scan.yml"])
        self.assertEqual(len(self.gh.prs), 1)
        self.assertEqual(self.gh.comments, [])

    # API

    def test_annotated_tag_resolves_to_the_commit(self):
        self.gh.tags["up/app", "v1.1.0"] = {"type": "tag", "sha": sha(50)}
        self.gh.annotated[sha(50)] = {"type": "commit", "sha": sha(51)}
        self.run_watch()
        self.assertEqual(self.candidate()["commit"], sha(51))

    def test_unchanged_upstream_answers_304_with_another_token(self):
        self.gh.add("up/app", release("v1.0.0"))
        self.run_watch()
        self.assertTrue(self.gh.cache_changed)
        again = FakeGitHub(cache=json.loads(json.dumps(self.gh.cache)), token="next run")
        again.add("up/app", release("v1.0.0"))
        self.gh = again
        self.assertEqual(self.run_watch()[0][0][1], "up to date at 1.0.0")
        self.assertEqual(again.stats, {"requests": 2, "not_modified": 1})  # the other is our own open PRs
        self.assertFalse(again.cache_changed)
        self.assertFalse(again.etag_mismatch)

    def test_changed_etag_formula_is_noticed(self):
        self.gh.replies = [(200, {"ETag": '"something else"'}, b"[]")]
        self.assertEqual(self.run_watch()[0][0][1], "up to date at 1.0.0")
        self.assertTrue(self.gh.etag_mismatch)

    def test_stops_cleanly_when_the_limit_is_nearly_used_up(self):
        self.recipe("zzz")
        self.gh.rate_remaining = watch.RATE_LIMIT_RESERVE
        results, failed = self.run_watch()
        self.assertFalse(failed)
        self.assertEqual(len(results), 1)
        self.assertIn("stopped by the rate limit", results[0][1])
        self.assertTrue(self.gh.stopped)

    def test_waits_for_retry_after_or_stops(self):
        self.gh.replies = [(403, {"Retry-After": "7"}, b"{}")]
        with mock.patch("time.sleep") as sleep:
            self.run_watch()
        sleep.assert_called_once_with(7)
        self.assertEqual(len(self.open()), 1)
        self.gh.replies = [(429, {"Retry-After": "900"}, b"{}")]
        self.assertIn("stopped by the rate limit", self.run_watch()[0][0][1])

    def test_untrusted_text_stays_inside_its_code_span(self):
        self.assertEqual(watch.code("a`|b\n@x"), "`a\\|b@x`")

    def test_golden_candidate(self):
        """The sample that lint checks against schema/candidate.schema.json is real output."""
        self.recipe("app", extra=GAP)
        self.gh.add("up/app", release("v1.2.0"), release("v1.1.0"))
        self.run_watch()
        self.assertEqual(watch.render(self.candidate("1.2.0")), GOLDEN.read_text())


if __name__ == "__main__":
    unittest.main()
