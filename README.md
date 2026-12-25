# reel-registry

An [aqua](https://aquaproj.github.io/) registry of desktop apps from GitHub, for installing them with
[mise](https://mise.jdx.dev/). You list apps in your mise config, and they install like CLI tools. With the
[`reel`](https://github.com/uxsoft/reel) helper, their launchers and icons appear and disappear with them.

Every version is checked by this registry's CI before mise can install it (see [Allow-list](#allow-list)).

## Setup

Add this registry to your global mise config, `~/.config/mise/config.toml`:

```toml
[settings]
aqua.registries = ["https://github.com/uxsoft/reel-registry"]

[hooks]
postinstall   = "reel desktop sync"
postuninstall = "reel desktop sync"
```

Or from the command line:

```sh
mise settings add aqua.registries https://github.com/uxsoft/reel-registry
```

The hooks run the `reel` helper, which creates and removes `.desktop` files and icons on Linux, and the `.app` in
`~/Applications` on macOS. Without the hooks, the apps still install, but you start them from the install
directory. `reel` isn't released yet. Once it is, `mise use -g aqua:reel` and then `reel setup` add both
sections for you.

## Use

Apps go in your global config, under their short names:

```sh
mise use -g aqua:disktree            # install the newest approved version
mise use -g aqua:girard@0.1          # any approved 0.1.x
mise upgrade                         # move to newer approved versions within your ranges
mise ls --prunable                   # preview what an uninstall would remove
mise prune                           # after deleting an app's line from the config: uninstall it
```

The resulting config is easy to keep in your dotfiles together with `mise.lock`:

```toml
[tools]
"aqua:disktree"      = "latest"
"aqua:girard"        = "0.1"
"aqua:steam-in-rust" = "0.24"
```

Use the short names. mise treats `aqua:disktree` and `aqua:tobi/disktree` as two different tools, so listing both
installs the app twice.

## Apps

| Name | Upstream | linux-x64 | linux-arm64 | macos-arm64 |
|---|---|---|---|---|
| `disktree` | [tobi/disktree](https://github.com/tobi/disktree) | ✓ | ✓ | ✓ |
| `girard` | [uxsoft/girard-rs](https://github.com/uxsoft/girard-rs) | ✓ | registry build (coming) | ✓ |
| `steam-in-rust` | [madonchik123/SteamInRust](https://github.com/madonchik123/SteamInRust) | registry build (coming) | registry build (coming) | ✓ |

"Registry build" means upstream doesn't ship that platform, so this registry builds it from upstream's source. Until
those builds are published, installing on those platforms fails with a download error.

## Allow-list

Each recipe accepts only versions this registry has scanned. A newer upstream release fails until CI approves it:

```
This version has not been scanned by reel-registry yet. Pin the newest approved version or retry later.
```

So right after an upstream release, `latest` resolves to the previous approved version, and an explicit newer pin
fails. Approved versions are the ones matched by `version_constraint` in `pkgs/<owner>/<repo>/registry.yaml`.
Versions that were withdrawn fail with a message that links to their scan record.

## Repository layout

```
registry.yaml                          # generated from pkgs/**/registry.yaml: don't edit by hand
pkgs/<owner>/<repo>/registry.yaml      # aqua package definition, including the alias and the allow-list
pkgs/<owner>/<repo>/pkg.yaml           # versions to test-install
pkgs/<owner>/<repo>/reel.toml          # desktop integration for the reel helper (schema/reel.schema.json)
pkgs/<owner>/<repo>/files/             # desktop files the registry supplies when upstream has none
policy/                                # conftest policies run by lint (aqua's, plus reel's alias and allow-list rules)
```

## Adding an app

Open a PR that adds `pkgs/<owner>/<repo>/` with these files:

1. `registry.yaml`, with:
   - exactly one alias: lowercase `^[a-z0-9][a-z0-9-]*$`, unique, usually the repo name in kebab-case
   - a `version_constraint: semver("<= X.Y.Z")` that pins the version you tested
   - the catch-all `version_overrides` entry, copied from an existing recipe
2. `pkg.yaml`, listing that version.
3. `reel.toml`, which tells reel where the `.desktop` file, the icons and the `.app` are.
4. If upstream ships no Linux desktop files, `files/<app>.desktop` and an icon, with their sources noted.
5. A regenerated root registry: run `aqua i -l` (installs the tools pinned in `aqua.yaml`), then `argd gr`.

Lint checks:
- that the root `registry.yaml` is up to date
- the aqua schema and policies
- the alias and allow-list rules
- the `reel.toml` schema
- `desktop-file-validate`
- the workflows, with actionlint

A maintainer reviews and merges new recipes. After that, CI raises the allow-list for new upstream versions.

To try a recipe locally:

```sh
MISE_AQUA_REGISTRIES=file://$PWD mise install aqua:disktree@0.11.0
```

## Licence

MIT, see [LICENSE](LICENSE). Each app keeps its own licence. Files copied from upstreams say where they came from (for
example [pkgs/madonchik123/SteamInRust/files/README.md](pkgs/madonchik123/SteamInRust/files/README.md)).
