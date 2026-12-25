package reel

import rego.v1

# The reel allow-list gate (DESIGN.md §5.1). The top-level version_constraint holds
# the newest approved version, optionally minus yanked versions. The last
# version_overrides entry is a catch-all that refuses every other version with
# error_message. It must not set no_asset: mise checks no_asset first and then reports
# "no asset released" instead of the message.

reel_constraint_pattern := `^semver\("<= [0-9]+\.[0-9]+\.[0-9]+"\)( && Version != "v?[0-9A-Za-z.+-]+")*$`

reel_gate_message := "This version has not been scanned by reel-registry yet."

# Helper: the per-package registry files (also defined in aliases.rego; rego merges them).
reel_pkg_entries contains entry if {
	some entry in input
	startswith(entry.path, "pkgs/")
	endswith(entry.path, "/registry.yaml")
}

deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	vc := object.get(pkg, "version_constraint", "")
	not regex.match(reel_constraint_pattern, vc)
	msg := sprintf("%s: version_constraint %q must be the allow-list form semver(\"<= X.Y.Z\") [&& Version != \"vA\"]...", [entry.path, vc])
}

deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	vos := object.get(pkg, "version_overrides", [])
	not reel_catch_all(vos)
	msg := sprintf("%s: the last version_overrides entry must be the catch-all: version_constraint \"true\", error_message starting with %q, and no no_asset (mise would hide the message)", [entry.path, reel_gate_message])
}

reel_catch_all(vos) if {
	count(vos) > 0
	last := vos[count(vos) - 1]
	last.version_constraint == "true"
	not object.get(last, "no_asset", false)
	startswith(object.get(last, "error_message", ""), reel_gate_message)
}
