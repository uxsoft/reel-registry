# Registry-supplied files for madonchik123/SteamInRust

Upstream publishes no Linux desktop files, so reel-registry supplies them. `reel.toml` points at them.

| File | Source |
|---|---|
| `steam-in-rust.desktop` | Written for reel-registry (MIT, see the repository LICENSE). |
| `steam-in-rust.png` | A byte-for-byte copy of upstream [`assets/icon-256.png`](https://github.com/madonchik123/SteamInRust/blob/v0.24.1/assets/icon-256.png) at tag `v0.24.1` (commit `ee2aeb88ec`; the icon was last changed in `7fa3db0d2d`). Git blob `2bd989a02ea09b8363be68b0dc26ee5b8f478a62`, sha256 `177204b3f9a837ff710686cc74859acfdb379f305ee28c9f5ed51a574f90621f`. |
| `LICENSE.upstream` | Upstream's licence, which covers the icon: MIT, © 2026 SteamInRust contributors. |

Upstream's licence also states that Steam and the Steam logo are trademarks of Valve Corporation, and that SteamInRust is not affiliated with Valve. The same applies to reel-registry.

When upstream changes the icon, copy the new file from the release tag and update this table.
