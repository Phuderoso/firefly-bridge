# Changelog

All notable changes to firefly-bridge. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

<!-- Add planned or merged-but-unreleased items here, one bullet per item. -->

## [0.5.0] - unreleased

### Added

- GitHub comment channel commands ship with the wheel: `pip install firefly-bridge`
  now installs `channel-gh`, `channel-keygen`, `channel-knock` and `channel-call`.
  `scripts/` stays the source of truth; the build copies those files into the package.
- Offline demo of a signed HMAC request/response round trip through an in-process
  mock server: `python -m firefly_bridge.demo` or `python examples/offline_hmac_demo.py`.
  It shows acceptance, response verification, replay rejection and tamper rejection.
- `SECURITY.md`: how to report a vulnerability, and what the HMAC signing does
  (integrity and authentication) and does not do (no confidentiality, no
  protection against key theft, verification is opt-in).
- `docs/PLAN_B.md`: the public fallback-channel convention from issue #2.
- `doctor` adds an `environment` block: Python version and support, OS and whether
  it provides Unix sockets/`fcntl`, config file found, `live_send`, state dir
  exists/writable, `gh` found, and channel commands found. Local and read-only.
- `docs/COMPATIBILITY.md`: OS, Python and component compatibility, stated honestly.
- `ROADMAP.md`: unreleased ideas, with no dates.
- README: one-line purpose statement, badges (PyPI version, license, CI, Python
  versions), a "Tools at a glance" table and a "Limits" section.

### Changed

- README Install section now says the package is on PyPI (`pip install firefly-bridge`)
  instead of "Once the package is published to PyPI".
- Version 0.5.0.

## [0.4.0] - 2026-11-25

Stable packaging release of the 0.4.0rc1 public tree.

- Set the package version to stable `0.4.0` (no longer a PEP 440 pre-release).
- Added `[project.urls]` (Homepage, Repository, Issues, Changelog) pointing at the GitHub repository.
- Included `scripts/` and `samples/` in the source distribution, plus `tests/conftest.py` and `tests/hmac_fixtures.py` so `pytest` from the sdist has its fixtures.

## [0.4.0rc1] - 2026-11-25


Public tree of the same-machine ACP broker and the optional GitHub comment channel.

- Agent names, wake filenames, channel repo/PR, paths, and the relay principal
  come from config. Shipped defaults are placeholders (`agent-a`, `agent-b`,
  `agent-c`) with `permission_mode` pending.
- `allow_all_own_turns` remains available per agent and is off unless set.
- `live_send` defaults to false. Knock stays dry-run unless
  `CHANNEL_KNOCK_LIVE=1` and the gate file both exist.
- HMAC and IPC secrets are files (mode 0600) referenced by config, not values
  in the repository.

## History notes

- The public repository history starts at the squashed import `afe147d`
  ("docs: name the repository clone URL", 0.4.0rc1 tree). Earlier release
  candidates were developed outside this repository and are not listed here.
- `0.4.0` is the commit `ec4ef21` ("release: prepare stable 0.4.0 packaging"),
  merged as PR #1 in `35d39f3`, tagged `v0.4.0`, and published on PyPI on
  2026-11-25.
