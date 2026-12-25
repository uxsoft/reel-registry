#!/usr/bin/env python3
"""Edits the allow-list in pkgs/<owner>/<repo>/registry.yaml (DESIGN.md §5.1).

  allowlist.py add  <recipe> <tag>   approve a scanned tag
  allowlist.py yank <recipe> <tag>   withdraw a tag, with an error_message for its users

It edits the text, so comments and layout survive, and then compares the parsed YAML before
and after: anything but the intended change is an error. Needs yq (mikefarah) on PATH.
"""

import copy
import json
import pathlib
import re
import subprocess
import sys

TAG = re.compile(r"^[0-9A-Za-z._/+-]+\Z", re.ASCII)
# A constraint line holding a list of tags, also as the first key of a version_overrides entry.
LIST_LINE = re.compile(
    r'^(?P<head> *(?:- )?version_constraint: )Version in \[(?P<tags>(?:"[^"\n]+"(?:, "[^"\n]+")*)?)\](?P<tail>[ \t]*(?:#.*)?)$',
    re.M,
)
CATCH_ALL = re.compile(r'^(?P<indent> +)- version_constraint: "true"[ \t]*$', re.M)


class AllowListError(Exception):
    pass


def parse(text):
    out = subprocess.run(["yq", "-o=json", "."], input=text, capture_output=True, text=True)
    if out.returncode:
        raise AllowListError(f"invalid YAML: {out.stderr.strip()}")
    return json.loads(out.stdout)


def package_of(doc):
    if len(doc["packages"]) != 1:
        raise AllowListError("a recipe must hold exactly one package")
    return doc["packages"][0]


def tags_in(constraint):
    """The tags of a Version in [...] or Version == "..." constraint."""
    return re.findall(r'"([^"]+)"', constraint)


def constraint_of(tags):
    return "Version in [" + ", ".join(f'"{t}"' for t in tags) + "]"


def approved(pkg):
    return tags_in(pkg.get("version_constraint", ""))


def yanked(pkg):
    return [
        tags_in(o.get("version_constraint", ""))[0]
        for o in pkg.get("version_overrides") or []
        if o.get("version_constraint", "").startswith("Version ==")
    ]


def scan_path(package, version):
    return f"scans/{package}/{version}.json"


def version_of(pkg, tag):
    return tag.removeprefix(pkg.get("version_prefix") or "").removeprefix("v")


def yank_message(pkg, tag):
    package = f"{pkg['repo_owner']}/{pkg['repo_name']}"
    path = scan_path(package, version_of(pkg, tag))
    return f"{pkg['aliases'][0]['name']} {tag} was yanked by reel-registry: see {path}"


def verified(text, expected):
    if parse(text) != expected:
        raise AllowListError("the edit would change more than the allow-list, edit the recipe by hand")
    return text


def add(text, tag):
    if not TAG.match(tag):
        raise AllowListError(f"invalid tag {tag!r}")
    doc = parse(text)
    pkg = package_of(doc)
    if tag in yanked(pkg):
        raise AllowListError(f"{tag} is yanked")
    tags = approved(pkg)
    if tag in tags:
        return text
    expected = copy.deepcopy(doc)
    package_of(expected)["version_constraint"] = constraint_of([*tags, tag])

    def edit(match):
        if match["head"].lstrip().startswith("-"):
            return match[0]  # an entry of version_overrides
        return f"{match['head']}{constraint_of([*tags_in(match['tags']), tag])}{match['tail']}"

    return verified(LIST_LINE.sub(edit, text), expected)


def yank(text, tag):
    doc = parse(text)
    pkg = package_of(doc)
    if tag in yanked(pkg):
        raise AllowListError(f"{tag} is already yanked")
    expected = copy.deepcopy(doc)
    new = package_of(expected)
    message = yank_message(pkg, tag)
    overrides = new.get("version_overrides") or []
    holders = [h for h in [new, *overrides] if tag in tags_in(h.get("version_constraint", ""))]
    if not holders:
        raise AllowListError(f"{tag} is not approved, so there is nothing to yank")
    for holder in holders:
        left = [t for t in approved(holder) if t != tag]
        if not left and holder is not new:
            # Lint needs at least one tag here, and removing the block is a human's decision.
            raise AllowListError(f"{tag} is the only version of a format-change entry, remove that entry by hand")
        holder["version_constraint"] = constraint_of(left)
    overrides.insert(len(overrides) - 1, {"version_constraint": f'Version == "{tag}"', "error_message": message})

    text = LIST_LINE.sub(
        lambda m: f"{m['head']}{constraint_of([t for t in tags_in(m['tags']) if t != tag])}{m['tail']}", text
    )
    matches = list(CATCH_ALL.finditer(text))
    if not matches:
        raise AllowListError("no catch-all entry found")
    last = matches[-1]
    # Go above the comment that belongs to the catch-all.
    start = last.start()
    while start and (line := text[text.rfind("\n", 0, start - 1) + 1 : start]).lstrip().startswith("#"):
        start -= len(line)
    entry = (
        f'{last["indent"]}- version_constraint: Version == "{tag}"\n'
        f'{last["indent"]}  error_message: {json.dumps(message, ensure_ascii=False)}\n'
    )
    return verified(text[:start] + entry + text[start:], expected)


def main(argv):
    if len(argv) != 4 or argv[1] not in ("add", "yank"):
        print(__doc__, file=sys.stderr)
        return 2
    path = pathlib.Path(argv[2])
    try:
        path.write_text({"add": add, "yank": yank}[argv[1]](path.read_text(), argv[3]))
    except AllowListError as e:
        print(f"{path}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
