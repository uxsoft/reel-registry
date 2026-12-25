"""Git and lint steps that approve.py and yank.py share."""

import json
import os
import pathlib

import allowlist
from scan import ScanError, clean, run

BOT = {
    "GIT_AUTHOR_NAME": "github-actions[bot]",
    "GIT_AUTHOR_EMAIL": "41898282+github-actions[bot]@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "github-actions[bot]",
    "GIT_COMMITTER_EMAIL": "41898282+github-actions[bot]@users.noreply.github.com",
}


def git(root, *args):
    return run("git", "-C", root, *args, env=BOT).stdout.strip()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def regenerate(root):
    """Rebuilds the root registry.yaml and applies the lint policies. Pushes made with
    GITHUB_TOKEN don't start lint.yml, so this is the only lint that sees the result."""
    run("argd", "generate-registry", cwd=root)
    recipes = sorted(str(p.relative_to(root)) for p in pathlib.Path(root).glob("pkgs/*/*/*.yaml") if p.name in ("registry.yaml", "pkg.yaml"))
    run("conftest", "test", "--policy", "policy", "--all-namespaces", "--combine", "registry.yaml", *recipes, cwd=root)


def recipes(root):
    for path in sorted(pathlib.Path(root).glob("pkgs/*/*/registry.yaml")):
        yield path, allowlist.package_of(allowlist.parse(path.read_text()))


def person(actor):
    """The maintainer who started the workflow. A bot can't make their decisions."""
    if not actor or actor.endswith("[bot]"):
        raise ScanError("this needs a maintainer, not a bot")
    return actor


def reason_text(reason):
    reason = clean(reason, 500)
    if not reason:
        raise ScanError("a reason is needed")
    return reason


def summary(text):
    print(text)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a") as f:
            f.write(text + "\n")
