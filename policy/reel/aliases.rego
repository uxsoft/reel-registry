package reel

import rego.v1

# reel short names (DESIGN.md §3): every package declares exactly one alias, which is
# the name users type (`mise use -g aqua:disktree`). Names are lowercase
# ^[a-z0-9][a-z0-9-]*$, never contain "/", and are unique across the registry.
#
# policy/aqua/registry/aliases.rego checks the generated root registry.yaml for
# duplicates and collisions as well. These rules also read the per-package files, so
# they catch problems even when the root file hasn't been regenerated.

# Helper: owner/repo, or the explicit name.
reel_name(pkg) := pkg.name if {
	object.get(pkg, "name", "") != ""
} else := concat("/", [pkg.repo_owner, pkg.repo_name])

reel_alias_pattern := `^[a-z0-9][a-z0-9-]*$`

# Helper: the per-package registry files.
reel_pkg_entries contains entry if {
	some entry in input
	startswith(entry.path, "pkgs/")
	endswith(entry.path, "/registry.yaml")
}

# Helper: alias name -> package names (owner/repo) that claim it, from the per-package files.
reel_alias_claims[name] contains reel_name(pkg) if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	some alias in object.get(pkg, "aliases", [])
	name := object.get(alias, "name", "")
}

# Helper: every package name in the per-package files, lowercased.
reel_pkg_names_lower contains lower(reel_name(pkg)) if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
}

# exactly one alias per package
deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	n := count(object.get(pkg, "aliases", []))
	n != 1
	msg := sprintf("%s: a reel package must declare exactly one alias, found %d", [entry.path, n])
}

# the alias follows the naming rule
deny contains msg if {
	some entry in reel_pkg_entries
	some pkg in entry.contents.packages
	some alias in object.get(pkg, "aliases", [])
	name := object.get(alias, "name", "")
	not regex.match(reel_alias_pattern, name)
	msg := sprintf("%s: alias %q must match %s", [entry.path, name, reel_alias_pattern])
}

# no two packages share an alias
deny contains msg if {
	some name, owners in reel_alias_claims
	count(owners) > 1
	msg := sprintf("alias %q is claimed by more than one package: %s", [name, concat(", ", sort(owners))])
}

# an alias never equals another package's owner/repo (case-insensitive)
deny contains msg if {
	some name, owners in reel_alias_claims
	lower(name) in reel_pkg_names_lower
	msg := sprintf("alias %q collides with a package name (claimed by %s)", [name, concat(", ", sort(owners))])
}
