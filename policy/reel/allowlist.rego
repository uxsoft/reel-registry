package reel

import rego.v1

# The reel allow-list gate (DESIGN.md §5.1). The top-level version_constraint lists the
# approved upstream tags one by one. A range such as semver("<= 1.2.3") would also match
# versions nobody scanned: skipped ones, and backports published later.
#
# version_overrides may hold, in this order:
#   - format changes, and tags with their own values for the recipe's vars. They install
#     something, so they need the same list of tags;
#   - yanks: Version == "<tag>" with an error_message;
#   - last, the catch-all that refuses every other version with error_message.
# None of them may set no_asset: mise checks it first and then reports "no asset released"
# instead of the message.

reel_constraint_pattern := `^Version in \["[0-9A-Za-z._/+-]+"(, "[0-9A-Za-z._/+-]+")*\]$`

# Only while the last approved version is yanked, so that it can be pulled right away, or when
# version_overrides entries approve the tags.
reel_empty_constraint := "Version in []"

reel_yank_pattern := `^Version == "[0-9A-Za-z._/+-]+"$`

reel_gate_message := "This version has not been scanned by reel-registry yet."

# Helper: the per-package registry files (also defined in aliases.rego; rego merges them).
reel_pkg_entries contains entry if {
	some entry in input
	startswith(entry.path, "pkgs/")
	endswith(entry.path, "/registry.yaml")
}

reel_tags(constraint) := {trim(t, `"`) | some t in regex.find_n(`"[^"]+"`, constraint, -1)}

deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	vc := object.get(pkg, "version_constraint", "")
	not regex.match(reel_constraint_pattern, vc)
	not reel_empty_is_fine(pkg)
	msg := sprintf("%s: version_constraint %q must be the allow-list form Version in [\"<tag>\", ...] (empty only next to a yank or an entry that approves tags)", [entry.path, vc])
}

deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	vos := object.get(pkg, "version_overrides", [])
	not reel_catch_all(vos)
	msg := sprintf("%s: the last version_overrides entry must be the catch-all: version_constraint \"true\", and error_message starting with %q", [entry.path, reel_gate_message])
}

deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	some vo in object.get(pkg, "version_overrides", [])
	"no_asset" in object.keys(vo)
	msg := sprintf("%s: version_overrides entry %q must not set no_asset (mise would hide the error_message)", [entry.path, object.get(vo, "version_constraint", "")])
}

deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	some i, vo in object.get(pkg, "version_overrides", [])
	i < count(pkg.version_overrides) - 1
	vc := object.get(vo, "version_constraint", "")
	not regex.match(reel_override_pattern(vo), vc)
	msg := sprintf("%s: version_overrides entry %q must be Version == \"<tag>\" with an error_message (a yank), or Version in [\"<tag>\", ...]", [entry.path, vc])
}

# mise uses the first match, so a yanked tag that is still approved would install.
deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	some vo in object.get(pkg, "version_overrides", [])
	reel_is_error(vo)
	some tag in reel_tags(object.get(vo, "version_constraint", ""))
	some approved in array.concat([pkg], [o | some o in pkg.version_overrides; not reel_is_error(o)])
	tag in reel_tags(object.get(approved, "version_constraint", ""))
	msg := sprintf("%s: %s is yanked but still approved", [entry.path, tag])
}

reel_empty_is_fine(pkg) if {
	pkg.version_constraint == reel_empty_constraint
	some vo in object.get(pkg, "version_overrides", [])
	not reel_is_error(vo)
	regex.match(reel_constraint_pattern, vo.version_constraint)
}

reel_empty_is_fine(pkg) if {
	pkg.version_constraint == reel_empty_constraint
	some vo in object.get(pkg, "version_overrides", [])
	reel_is_error(vo)
	regex.match(reel_yank_pattern, vo.version_constraint)
}

reel_is_error(vo) if object.get(vo, "error_message", "") != ""

reel_override_pattern(vo) := reel_yank_pattern if reel_is_error(vo)

reel_override_pattern(vo) := reel_constraint_pattern if not reel_is_error(vo)

reel_catch_all(vos) if {
	count(vos) > 0
	last := vos[count(vos) - 1]
	last.version_constraint == "true"
	startswith(object.get(last, "error_message", ""), reel_gate_message)
}
