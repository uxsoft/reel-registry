# reel-registry

An [aqua](https://aquaproj.github.io/) registry of desktop apps from GitHub, for installing them with
[mise](https://mise.jdx.dev/). You list apps in your mise config, and they install like CLI tools. With the
[`reel`](https://github.com/uxsoft/reel) helper, their launchers and icons appear and disappear with them.

Every version is checked by this registry's CI before mise can install it (see [Allow-list](#allow-list)).

## Setup

```sh
mise settings add aqua.registries https://github.com/uxsoft/reel-registry
mise use -g aqua:reel && reel setup
```

The first line comes first because mise finds `aqua:reel` only through this registry. `reel setup` then adds the hooks. In
the end your global mise config, `~/.config/mise/config.toml`, has these lines, which you can also add by hand:

```toml
[settings]
aqua.registries = ["https://github.com/uxsoft/reel-registry"]

[hooks]
postinstall   = "reel desktop sync"
postuninstall = "reel desktop sync"
```

The hooks run the `reel` helper, which creates and removes `.desktop` files and icons on Linux, and the `.app` in
`~/Applications` on macOS. Without the hooks, the apps still install, but you start them from the install
directory.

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

| Name | Upstream | linux-x64 | macos-arm64 |
|---|---|---|---|
| `disktree` | [tobi/disktree](https://github.com/tobi/disktree) | ✓ | ✓ |
| `girard` | [uxsoft/girard-rs](https://github.com/uxsoft/girard-rs) | ✓ | ✓ |
| `ghostty` | [ghostty.org](https://ghostty.org) | [community build](https://github.com/pkgforge-dev/ghostty-appimage) | ✓ |
| `steam-in-rust` | [madonchik123/SteamInRust](https://github.com/madonchik123/SteamInRust) | registry build | ✓ |

Three command-line programs are listed here too, for the same two platforms. They get no launcher:

| Name | Upstream | Command |
|---|---|---|
| `blood` | [anomalyco/blood](https://github.com/anomalyco/blood), the toolchain for the Blood programming language | `blood` |
| `mc-rs` | [uxsoft/mc-rs](https://github.com/uxsoft/mc-rs), a terminal file manager | `mc` |
| `reel` | [uxsoft/reel](https://github.com/uxsoft/reel), the helper | `reel` |

If Midnight Commander is installed as well, `mc` starts mc-rs in shells where mise is active.

Update Blood with `mise upgrade`. `blood update` installs a compiler in `~/.blood` instead, and so does Blood when a
project pins another version and you agree to the download. This registry hasn't scanned those.

"Community build" means that upstream ships nothing for that platform, and the file comes from another project. For Ghostty,
that is an AppImage built from the source that Ghostty signs.

"Registry build" means upstream doesn't ship that platform, so this registry builds it from upstream's source: see
[Registry builds](#registry-builds). It isn't an official upstream build. linux-arm64 isn't supported.

## Allow-list

Each recipe accepts only versions this registry has scanned. A newer upstream release fails until CI approves it:

```
This version has not been scanned by reel-registry yet. Pin the newest approved version or retry later.
```

So right after an upstream release, `latest` resolves to the previous approved version, and an explicit newer pin
fails. The approved versions are the upstream tags listed in `version_constraint` in
`pkgs/<owner>/<repo>/registry.yaml`, one by one. A range would also let in releases nobody scanned, such as a backport
published later.
Versions that were withdrawn fail with a message that names their scan record. If every version of an app was withdrawn,
the list is empty until a scan approves another one.

## Repository layout

```
registry.yaml                          # generated from pkgs/**/registry.yaml: don't edit by hand
pkgs/<owner>/<repo>/registry.yaml      # aqua package definition, including the alias and the allow-list
pkgs/<owner>/<repo>/pkg.yaml           # versions to test-install
pkgs/<owner>/<repo>/reel.toml          # desktop integration for the reel helper (schema/reel.schema.json)
pkgs/<owner>/<repo>/vendor.toml        # only for an app whose GitHub releases mise can't use directly: where its vendor publishes it (schema/vendor.schema.json)
pkgs/<owner>/<repo>/files/             # desktop files the registry supplies when upstream has none
candidates/<owner>/<repo>/<version>.json  # a version being checked, written by the watcher (schema/candidate.schema.json)
scans/<owner>/<repo>/<version>.json    # scan record of an approved version (schema/scan.schema.json)
scripts/vendor.py                      # turns a vendor's new version into a release of this repo, before the watcher runs
scripts/watch.py                       # the release watcher, run hourly by .github/workflows/watch.yml
builds/<owner>/<repo>/build.sh          # builds the platforms upstream doesn't ship
scripts/build.py                       # plans and publishes those builds (build.yml)
scripts/scan.py, smoke.sh              # the checks in .github/workflows/scan.yml
scripts/approve.py                     # merges or blocks a scanned PR (approve.yml)
scripts/yank.py                        # withdraws a version (yank.yml)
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
3. `reel.toml`, which tells reel where the `.desktop` file, the icons and the `.app` are. If the program has an argument
   that prints something and exits without opening a window, name it, so that the scan can start the program:
   `[scan]` with `version_args = ["--version"]`. Only command-line programs such as `reel` and `mc-rs` have no `reel.toml`. The scan
   starts them with `--version`. If the app doesn't run on Ubuntu 22.04, add `ubuntu = "24.04"` to `[scan]`: the scan then
   tests it there.
4. If upstream ships no Linux desktop files, `files/<app>.desktop` and an icon, with their sources noted.
5. A regenerated root registry: run `aqua i -l` (installs the tools pinned in `aqua.yaml`), then `argd gr`.

Lint checks:
- that the root `registry.yaml` is up to date
- the aqua schema and policies
- the alias and allow-list rules
- the `reel.toml` and `vendor.toml` schemas
- `desktop-file-validate`
- the workflows, with actionlint, and the scripts in `builds/`, with shellcheck
- the unit tests in `scripts/tests`, and the schemas of `candidates/` and `scans/`

A maintainer reviews and merges new recipes. After that, the app is watched automatically: see
[How new versions are picked up](#how-new-versions-are-picked-up).

For an app that isn't on GitHub, see [Apps from their vendor](#apps-from-their-vendor).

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

## How versions are scanned and approved

The watcher starts `scan.yml` on each version-bump PR. It downloads every platform's archive and checks:

| Check | Blocks the version when |
|---|---|
| `checksum` | upstream's checksum file is missing or doesn't match |
| `provenance` | a published attestation, cosign signature or SLSA provenance doesn't verify. Publishing none is only a warning, and so is having only the attestation that GitHub adds to every immutable release: it doesn't say how the file was built. For a vendor's `.deb`: the vendor's signed apt index gives another sha256. |
| `gap-build` | our own build is missing, or was made from another commit than the candidate's |
| `virustotal` | any engine calls an archive or program malicious |
| `clamav`, `yara` | anything matches |
| `files` | the program, `.desktop` file, icons or `.app` are missing or invalid |
| `smoke` | `mise install` fails in Ubuntu 22.04, Arch or macOS, or the program doesn't fit the system. For a vendor's macOS app: Apple's signature isn't from the vendor's team. |
| `osv`, `cargo-audit`, `scorecard` | never, they only warn |

A blocking check that couldn't run also blocks. Then `approve.yml` takes over:

- **Everything passed:** it adds the tag to the allow-list, commits the scan record and merges the PR. Before that it checks
  that the PR and the release files are still the ones that were scanned.
- **Something failed:** it labels the PR `blocked` and comments with the reasons. The version stays uninstallable. The PR
  stays open, and is scanned again if upstream changes the release. The full record is the run's `scan-record` artifact.

If GitHub had no free runner for a smoke test, which happens with macOS, the scan is repeated up to 3 times before the PR
is blocked.

What a maintainer can do with a blocked PR:

```sh
gh run rerun <scan run id> --failed   # after a temporary problem, such as VirusTotal being unavailable
gh pr close <number>                  # reject the version, the watcher then proposes the next older one
gh workflow run approve.yml -f run_id=<scan run id> -f accept_virustotal='<why it is a false positive>'
```

The last one only works if 1 or 2 VirusTotal engines are the only objection. Such PRs also get the label
`needs-maintainer`. The reason and your name go into the scan record. If a YARA rule keeps matching a harmless app, add it
to `policy/yara-ignore.txt` in a normal PR, with the reason.

To test that the pipeline still catches malware, scan a candidate with the harmless EICAR test file added. It must end up
blocked:

```sh
gh workflow run scan.yml --ref <PR branch> -f candidate=candidates/<owner>/<repo>/<version>.json -f inject_eicar=true
```

`scan.yml` needs the repository secret `VIRUSTOTAL_API_KEY` (a free account is enough). Without it every version is
blocked. Files that VirusTotal doesn't know are uploaded to it, which makes them available to its customers.

## Apps from their vendor

Some vendors publish their app on their own server. mise can only list versions that are GitHub releases, so this registry
publishes one for each new version, named `<alias>-<version>`. It holds none of the vendor's files, only their checksums:

- `SHA256SUMS`: mise downloads the app from the vendor and compares it with this. If the vendor replaces a file later, the
  install fails.
- `vendor.json`: the addresses, and the values of the recipe's `vars` for this version.

`scripts/vendor.py` does this at the start of each `watch.yml` run. It takes the newest version that both of these have:

- **Linux:** the vendor's apt repository. Its signature must come from the key in the recipe's `files/`, whose fingerprint
  `vendor.toml` pins. The sha256 of the `.deb` comes from the signed index.
- **macOS:** the feed that the app updates itself from. It has no sha256, so the file is downloaded once to work it out. The
  scan then checks that Apple's signature is from the team in `vendor.toml`.

Some apps are on GitHub, but without a checksum file, or with names that a recipe can't spell out because they hold the build
time. For those, `vendor.toml` has `[github]` instead: the repository, the Apple team, and for each platform a regular
expression that must match exactly one file. The file's name becomes one of the recipe's `vars`, and the sha256 is the one that
GitHub lists for it. A release that lacks a file is left for later. Pre-releases are ignored.

The two can be mixed: `[github]` with only the Linux file, and `[macos]` with the vendor's feed. A version then counts once
both have it. A file whose name the recipe can spell out needs no `var`.

From there on the version is proposed, scanned and approved like any other. The differences:

- The recipe has a `name` of its own, `<vendor's domain>/<app>`, and `repo_owner`/`repo_name` name this registry, because its releases are here.
- If the recipe has `vars`, each approved tag gets its own `version_overrides` entry with their values, and the list in
  `version_constraint` stays empty.
- mise can't unpack a `.deb`. The recipe saves it as it is (`format: raw`), and `[linux.deb]` in `reel.toml` tells reel 0.2.0
  or newer to unpack it. Its install scripts never run.
- On macOS, these apps can't be started through a link, and `Contents/MacOS` on `PATH` would make `claude` start the desktop
  app. So the recipe links the whole `.app` (`src: Claude.app`, `link: bin/claude-desktop`), and `[macos.command]` in
  `reel.toml` tells reel to replace that link with a script.
- VirusTotal takes files up to 650 MB. The contents of a bigger archive are sent in several parts.
- The source of vendor apps isn't public, so `osv`, `cargo-audit` and `scorecard` have nothing to check. For an app with
  `[github]`, only `scorecard` runs.

A recipe can save an AppImage as it is (`format: raw`), and mise then runs it like any program. The scan unpacks it, without
starting it, and checks its contents too. The smoke test fails if they need a library that the system doesn't have.
Both file systems that AppImages use are supported, squashfs and DwarFS. An AppImage that brings its own glibc needs
`[scan]` `version_args` in `reel.toml`, because only starting it shows whether it works.

A Linux program that upstream publishes as it is, without an archive, works the same way: `format: raw`, and one file.
Several `files` entries with the same `src` give one program several commands.

## Registry builds

`build.yml` builds the platforms upstream doesn't ship and publishes them as a release of this repo, named
`<repo>-v<version>`. The watcher starts it on a version-bump PR when the recipe takes a platform from our releases (a
`type: http` override with a URL under `https://github.com/uxsoft/reel-registry/releases/download/`).

- It builds the commit that the candidate file names, on a GitHub runner, with upstream's `Cargo.lock` and Rust toolchain.
- Every archive gets a build provenance attestation. To check one:
  ```sh
  gh attestation verify <file> --repo uxsoft/reel-registry \
    --signer-workflow uxsoft/reel-registry/.github/workflows/build.yml
  ```
  The aqua CLI does this by itself. mise doesn't support attestations from another repo than the app's yet, so it checks
  only the checksum.
- `build.json` in the release names the commit and the sha256 of every archive. The scan waits for it.
- Building the same commit again changes nothing. If upstream moved the tag, the files are replaced, unless the version is
  already approved: then the build fails and the release stays as it is.

To build a version that has no candidate file:

```sh
gh workflow run build.yml -f release=madonchik123/SteamInRust@v0.24.1
```

**To add a build,** write `builds/<owner>/<repo>/build.sh`. It runs in the upstream checkout and gets `VERSION`, `TARGET` and
`OUT_DIR`. The archive's name must match the recipe's URL, and its layout the recipe's `files` and `reel.toml`.
`builds/lib.sh` has helpers. If upstream's source needs a fix, add it to `patches/` next to the script, as small as possible
and with the reason at the top. A patch that no longer applies fails the build.

**SteamInRust on Linux** isn't supported by upstream yet. Two patches make it compile and start: they turn on its X11 and
Wayland support, and leave out the tray icon, so closing the window quits the app. Videos and voice chat don't work there,
because upstream has no Linux code for them. The app announces new versions itself, but doesn't install
them on Linux, so updates still come through mise.

## Withdrawing a version

```sh
gh workflow run yank.yml -f app=disktree -f version=0.10.1 -f reason='Deletes the wrong folder'
```

This takes the tag off the allow-list, adds an error message for people who pinned it, writes the reason to the scan
record, and pushes to `main`. `mise upgrade` moves everyone else to the newest version that is still approved. A yanked
version can't be approved again.

## Licence

MIT, see [LICENSE](LICENSE). Each app keeps its own licence. Files copied from upstreams say where they came from (for
example [pkgs/madonchik123/SteamInRust/files/README.md](pkgs/madonchik123/SteamInRust/files/README.md)).
