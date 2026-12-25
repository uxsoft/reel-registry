package reel

import rego.v1

reel_pkg(owner, repo, aliases) := {
	"path": sprintf("pkgs/%s/%s/registry.yaml", [owner, repo]),
	"contents": {"packages": [{
		"repo_owner": owner,
		"repo_name": repo,
		"aliases": aliases,
		"version_constraint": "Version in [\"v1.0.0\"]",
		"version_overrides": [{"version_constraint": "true", "error_message": "This version has not been scanned by reel-registry yet."}],
	}]},
}

test_reel_alias_ok if {
	result := deny with input as [reel_pkg("tobi", "disktree", [{"name": "disktree"}])]
	count(result) == 0
}

test_reel_alias_missing if {
	result := deny with input as [reel_pkg("tobi", "disktree", [])]
	"pkgs/tobi/disktree/registry.yaml: a reel package must declare exactly one alias, found 0" in result
}

test_reel_alias_two if {
	result := deny with input as [reel_pkg("tobi", "disktree", [{"name": "disktree"}, {"name": "dt"}])]
	"pkgs/tobi/disktree/registry.yaml: a reel package must declare exactly one alias, found 2" in result
}

test_reel_alias_bad_name if {
	some name in ["DiskTree", "-disktree", "disk_tree", "tobi/disktree", ""]
	result := deny with input as [reel_pkg("tobi", "disktree", [{"name": name}])]
	sprintf("pkgs/tobi/disktree/registry.yaml: alias %q must match %s", [name, reel_alias_pattern]) in result
}

test_reel_alias_duplicate if {
	result := deny with input as [
		reel_pkg("tobi", "disktree", [{"name": "disktree"}]),
		reel_pkg("someone", "other", [{"name": "disktree"}]),
	]
	"alias \"disktree\" is claimed by more than one package: someone/other, tobi/disktree" in result
}
