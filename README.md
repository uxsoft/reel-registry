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
fails. The approved versions are the upstream tags listed in `version_constraint` in
`pkgs/<owner>/<repo>/registry.yaml`, one by one. A range would also let in releases nobody scanned, such as a backport
published later.
Versions that were withdrawn fail with a message that links to their scan record.

## Repository layout

```
registry.yaml                          # generated from pkgs/**/registry.yaml: don't edit by hand
pkgs/<owner>/<repo>/registry.yaml      # aqua package definition, including the alias and the allow-list
pkgs/<owner>/<repo>/pkg.yaml           # versions to test-install
pkgs/<owner>/<repo>/reel.toml          # desktop integration for the reel helper (schema/reel.schema.json)
pkgs/<owner>/<repo>/files/             # desktop files the registry supplies when upstream has none
candidates/<owner>/<repo>/<version>.json  # a version being checked, written by the watcher (schema/candidate.schema.json)
scripts/watch.py                       # the release watcher, run hourly by .github/workflows/watch.yml
policy/                                # conftest policies run by lint (aqua's, plus reel's alias and allow-list rules)
```

## Adding an app

Open a PR that adds `pkgs/<owner>/<repo>/` with these files:

1. `registry.yaml`, with:
   - exactly one alias: lowercase `^[a-z0-9][a-z0-9-]*$`, unique, usually the repo name in kebab-case
   - a `version_constraint: Version in ["vX.Y.Z"]` that lists the version you tested, spelled exactly like the upstream tag
   - the catch-all `version_overrides` entry, copied from an existing recipe. Don't add `no_asset`: mise would then
     print "no asset released" instead of the message.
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
- the watcher's unit tests, and the schema of `candidates/`

A maintainer reviews and merges new recipes. After that, the app is watched automatically: see
[How new versions are picked up](#how-new-versions-are-picked-up).

To try a recipe locally:

```sh
MISE_AQUA_REGISTRIES=file://$PWD mise install aqua:disktree@0.11.0
```

## How new versions are picked up

`watch.yml` runs every hour. For each `pkgs/**/registry.yaml`, it compares upstream's newest GitHub release with the
newest version in the recipe's allow-list. If upstream is ahead, it opens a PR such as "disktree 0.11.0 → 0.12.0" and
starts lint, the scan and any gap builds on it.

**To add an app to the watcher, merge its recipe.** There is no separate list. The watcher reads everything it needs from
the recipe: the upstream repo, the approved version, yanked versions, and the platforms that need a gap build.

- **Pre-releases** are ignored. To include them for one app, add this to its `reel.toml`:
  ```toml
  [watch]
  prerelease = true
  ```
- **The PR changes no constraint.** It adds `candidates/<owner>/<repo>/<version>.json` with the upstream tag, the commit
  it points at, the release assets, and the versions that were skipped.
- **Each app has at most one open PR.** A newer version closes the older PR and labels it `superseded`. If upstream adds
  assets or moves the tag, the PR is updated and the checks run again.
- **Closing a PR rejects that version.** The watcher won't open it again and proposes the next older version that wasn't
  rejected. Reopen the PR to reconsider it. If upstream withdraws a release, its PR is closed the same way, but the
  version isn't rejected.
- **The watcher only touches its own commits.** Once someone else pushes to a `watch/**` branch, it leaves it alone. A
  newer version then doesn't close that PR, it only gets a comment.
- **Older backports aren't proposed.** Only releases newer than the newest approved version are. Others stay blocked.
- `version_filter` and `version_source` aren't supported. A recipe that uses them makes the run fail with a message.

To run it by hand, for one app or as a dry run:

```sh
gh workflow run watch.yml -f package=tobi/disktree -f dry_run=true
GITHUB_TOKEN=$(gh auth token) WATCH_DRY_RUN=true ./scripts/watch.py   # locally, needs yq
```

The checks appear on the PR as runs the watcher started. GitHub also lists a second lint run on it as "waiting for
approval", because `GITHUB_TOKEN` opened the PR. You can ignore that one.

GitHub turns off scheduled workflows in a public repo after 60 days without activity. If that happens, turn it back on
with `gh workflow enable watch.yml`.

The watcher uses the built-in `GITHUB_TOKEN`. That needs the repo setting "Allow GitHub Actions to create and approve pull
requests" (Settings → Actions → General).

## Licence

MIT, see [LICENSE](LICENSE). Each app keeps its own licence. Files copied from upstreams say where they came from (for
example [pkgs/madonchik123/SteamInRust/files/README.md](pkgs/madonchik123/SteamInRust/files/README.md)).
