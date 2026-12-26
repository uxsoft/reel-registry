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

reel_ok_constraint := `Version in ["v0.9.0", "v0.11.0", "v0.12.0-rc.1"]`

reel_catch_all_entry := {"version_constraint": "true", "error_message": "This version has not been scanned by reel-registry yet. Pin the newest approved version or retry later."}

reel_yank_entry := {"version_constraint": `Version == "v0.10.1"`, "error_message": "yanked"}

reel_gate_messages(vc, vos, text) := {m |
	some m in deny with input as [reel_gate_pkg(vc, vos)]
	contains(m, text)
}

test_reel_gate_ok if {
	result := deny with input as [reel_gate_pkg(reel_ok_constraint, [reel_catch_all_entry])]
	count(result) == 0
}

test_reel_gate_ok_with_format_change_and_yank if {
	old := {"version_constraint": `Version in ["v0.1.0"]`, "asset": "old.tar.gz"}
	result := deny with input as [reel_gate_pkg(reel_ok_constraint, [old, reel_yank_entry, reel_catch_all_entry])]
	count(result) == 0
}

test_reel_gate_bad_constraint if {
	every vc in ["true", "", "false", `semver("<= 0.11.0")`, `Version in []`, `Version in ["v1.0.0"] || true`] {
		count(reel_gate_messages(vc, [reel_catch_all_entry], "must be the allow-list form")) == 1
	}
}

# Each tag with its own values for the recipe's vars.
test_reel_gate_empty_next_to_an_entry_that_approves if {
	entry := {"version_constraint": `Version in ["app-1.0.0"]`, "vars": [{"name": "build", "default": "x"}]}
	result := deny with input as [reel_gate_pkg(`Version in []`, [entry, reel_catch_all_entry])]
	count(result) == 0
	every bad in ["Version in []", `semver(">= 1")`, "true"] {
		vos := [object.union(entry, {"version_constraint": bad}), reel_catch_all_entry]
		count(reel_gate_messages(`Version in []`, vos, "must be the allow-list form")) == 1
	}
}

test_reel_gate_missing_catch_all if {
	count(reel_gate_messages(reel_ok_constraint, [], "catch-all")) == 1
}

test_reel_gate_catch_all_not_last if {
	other := {"version_constraint": `Version in ["v0.1.0"]`, "asset": "old.tar.gz"}
	count(reel_gate_messages(reel_ok_constraint, [reel_catch_all_entry, other], "catch-all")) == 1
}

test_reel_gate_no_asset if {
	every entry in [reel_catch_all_entry, reel_yank_entry] {
		bad := object.union(entry, {"no_asset": true})
		count(reel_gate_messages(reel_ok_constraint, [bad, reel_catch_all_entry], "must not set no_asset")) == 1
	}
}

test_reel_gate_override_with_a_range if {
	range := {"version_constraint": `semver("<= 0.1.0")`, "asset": "old.tar.gz"}
	count(reel_gate_messages(reel_ok_constraint, [range, reel_catch_all_entry], "must be Version ==")) == 1
}

test_reel_gate_yanked_but_approved if {
	count(reel_gate_messages(`Version in ["v0.10.1"]`, [reel_yank_entry, reel_catch_all_entry], "still approved")) == 1
}

test_reel_gate_empty_list_next_to_a_yank if {
	result := deny with input as [reel_gate_pkg("Version in []", [reel_yank_entry, reel_catch_all_entry])]
	count(result) == 0
}
