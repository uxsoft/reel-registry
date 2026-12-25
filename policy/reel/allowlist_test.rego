package reel

import rego.v1

reel_gate_pkg(vc, vos) := {
	"path": "pkgs/tobi/disktree/registry.yaml",
	"contents": {"packages": [{
		"repo_owner": "tobi",
		"repo_name": "disktree",
		"aliases": [{"name": "disktree"}],
		"version_constraint": vc,
		"version_overrides": vos,
	}]},
}

reel_catch_all_entry := {"version_constraint": "true", "error_message": "This version has not been scanned by reel-registry yet. Pin the newest approved version or retry later."}

test_reel_gate_ok if {
	result := deny with input as [reel_gate_pkg("semver(\"<= 0.11.0\")", [reel_catch_all_entry])]
	count(result) == 0
}

test_reel_gate_ok_with_yank if {
	yank := {"version_constraint": "Version == \"v0.10.1\"", "no_asset": true, "error_message": "yanked"}
	result := deny with input as [reel_gate_pkg("semver(\"<= 0.11.0\") && Version != \"v0.10.1\"", [yank, reel_catch_all_entry])]
	count(result) == 0
}

test_reel_gate_bad_constraint if {
	some vc in ["true", "", "false", "semver(\">= 0.11.0\")"]
	result := deny with input as [reel_gate_pkg(vc, [reel_catch_all_entry])]
	count({m | some m in result; contains(m, "must be the allow-list form")}) == 1
}

test_reel_gate_missing_catch_all if {
	result := deny with input as [reel_gate_pkg("semver(\"<= 0.11.0\")", [])]
	count({m | some m in result; contains(m, "catch-all")}) == 1
}

test_reel_gate_catch_all_not_last if {
	other := {"version_constraint": "semver(\"<= 0.1.0\")", "asset": "old.tar.gz"}
	result := deny with input as [reel_gate_pkg("semver(\"<= 0.11.0\")", [reel_catch_all_entry, other])]
	count({m | some m in result; contains(m, "catch-all")}) == 1
}

test_reel_gate_catch_all_with_no_asset if {
	entry := object.union(reel_catch_all_entry, {"no_asset": true})
	result := deny with input as [reel_gate_pkg("semver(\"<= 0.11.0\")", [entry])]
	count({m | some m in result; contains(m, "catch-all")}) == 1
}
