"""Tests for allowlist.py. Needs yq on PATH."""

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import allowlist  # noqa: E402
from allowlist import yank  # noqa: E402

RECIPE = '''# header
packages:
  - type: github_release
    repo_owner: tobi
    repo_name: disktree
    aliases:
      - name: disktree
    asset: x # Version in ["v9"]
    # Only the CI bot edits the constraints below.
    version_constraint: Version in ["v0.10.0", "v0.10.1", "v0.11.0"] # note
    version_overrides:
      # Why there is no no_asset.
      - version_constraint: "true"
        error_message: "This version has not been scanned by reel-registry yet."
'''
YANKED = RECIPE.replace('"v0.10.1", ', "").replace(
    "    version_overrides:\n",
    '''    version_overrides:
      - version_constraint: Version == "v0.10.1"
        error_message: "disktree v0.10.1 was yanked by reel-registry: see scans/tobi/disktree/0.10.1.json"
''',
)
OVERRIDE = '''    version_overrides:
      - version_constraint: Version in ["v0.1.0", "v0.2.0"]
        asset: old
'''


class AllowList(unittest.TestCase):
    def test_add_appends_only_this_tag(self):
        self.assertEqual(allowlist.add(RECIPE, "v0.12.0-rc.1"), RECIPE.replace('"v0.11.0"]', '"v0.11.0", "v0.12.0-rc.1"]'))

    def test_add_twice_changes_nothing(self):
        self.assertEqual(allowlist.add(RECIPE, "v0.11.0"), RECIPE)

    def test_add_leaves_format_changes_alone(self):
        text = RECIPE.replace("    version_overrides:\n", OVERRIDE)
        self.assertIn('["v0.1.0", "v0.2.0"]', allowlist.add(text, "v0.12.0"))

    def test_add_refuses_yanked_and_unsafe_tags(self):
        for tag in ("v0.10.1", 'v1"] || true', "v1\n", ""):
            with self.assertRaises(allowlist.AllowListError, msg=tag):
                allowlist.add(YANKED, tag)

    def test_add_to_an_empty_list(self):
        empty = YANKED.replace('["v0.10.0", "v0.11.0"]', "[]")
        self.assertIn('version_constraint: Version in ["v0.12.0"] # note', allowlist.add(empty, "v0.12.0"))

    def test_yank_writes_the_documented_yaml(self):
        self.assertEqual(yank(RECIPE, "v0.10.1"), YANKED)

    def test_yanks_keep_their_order(self):
        text = yank(YANKED, "v0.11.0")
        self.assertLess(text.index('== "v0.10.1"'), text.index('== "v0.11.0"'))

    def test_yank_the_last_version_leaves_an_empty_list(self):
        text = yank(yank(YANKED, "v0.11.0"), "v0.10.0")
        self.assertIn("version_constraint: Version in [] # note", text)

    def test_yank_a_version_with_its_own_format(self):
        text = yank(RECIPE.replace("    version_overrides:\n", OVERRIDE), "v0.1.0")
        self.assertIn('Version in ["v0.2.0"]', text)
        self.assertIn('Version == "v0.1.0"', text)
        with self.assertRaises(allowlist.AllowListError):
            yank(text, "v0.2.0")

    def test_yank_refuses_what_is_not_approved(self):
        for text, tag in ((RECIPE, "v0.12.0"), (RECIPE, "0.11.0"), (YANKED, "v0.10.1")):
            with self.assertRaises(allowlist.AllowListError):
                yank(text, tag)

    def test_unexpected_layout_is_refused(self):
        quoted = RECIPE.replace('Version in ["v0.10.0", "v0.10.1", "v0.11.0"] # note', "'Version in [\"v0.10.0\"]'")
        with self.assertRaises(allowlist.AllowListError):
            allowlist.add(quoted, "v1.0.0")

    def test_real_recipes(self):
        for path in ROOT.glob("pkgs/*/*/registry.yaml"):
            text = path.read_text()
            pkg = allowlist.package_of(allowlist.parse(text))
            values = dict.fromkeys(allowlist.vars_of(pkg), "x")
            self.assertIn('"v99.0.0"]', allowlist.add(text, "v99.0.0", values))
            for tag in allowlist.all_approved(pkg)[-1:]:
                self.assertIn(f'Version == "{tag}"', yank(text, tag))


if __name__ == "__main__":
    unittest.main()
