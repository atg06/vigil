# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-17

First release.

### Added

- Single static binary written in Go, standard library only.
- 12 commands: `templates`, `probe`, `ports`, `subdomain`, `tls`, `posture`, `secrets`, `deps`, `scan`, `validate`, `help` and `version`.
- Nuclei-compatible template engine (subset) for http, dns, tcp/network and ssl, detection only.
- 105 embedded detection-only templates, validated on every build.
- Scope lock: network-facing commands refuse to run without `-scope` or `-authorized`.
- Six output formats: table, JSON, JSONL, SARIF 2.1.0, Markdown and single-file HTML.
- English and Turkish interfaces (`--lang tr`).
- Apache-2.0 license.

### Known limits

- Only a subset of the Nuclei template format is supported (no workflows, headless, `code` protocol, interactsh or unsafe raw requests).
- CAA DNS records are skipped, and NXDOMAIN cannot be told apart from NODATA.

[0.1.0]: https://github.com/atg06/vigil/releases/tag/v0.1.0