# Vigil

Vigil is a single-binary security assessment tool written in Go. It bundles host and web reconnaissance, TLS and web-posture auditing, secret and dependency scanning, and a Nuclei-compatible template engine that **only detects** conditions. It never exploits anything.

- One static binary, zero third-party dependencies (Go standard library only).
- 105 embedded detection-only templates, validated on every build.
- A Nuclei-compatible template subset (http, dns, tcp/network, ssl).
- 12 commands, 6 output formats, English and Turkish interfaces (`--lang tr`).
- Scope lock: network-facing commands refuse to run without `-scope` or `-authorized`.

> **Legal and ethical notice.** Only scan systems you own or have explicit, written permission to test. Unauthorized scanning can be illegal. Vigil's scope lock is a safety net, not a substitute for authorization.

## Features

| Area | Command | What it does |
|---|---|---|
| Templates | `templates` | Runs detection templates over http, dns, tcp and ssl |
| Web recon | `probe` | Status, title, server, redirect chain and technology detection |
| Ports | `ports` | TCP connect scan with banner grabbing and a service guess |
| Subdomains | `subdomain` | Wordlist DNS brute force, optional crt.sh passive source |
| TLS | `tls` | Protocol versions, cipher suites, certificate checks |
| Web posture | `posture` | Security headers, cookie flags, CORS, CSP analysis |
| Secrets | `secrets` | Hard-coded secret scan of a directory or git history |
| Dependencies | `deps` | Matches lock files against a local OSV database, or emits an SBOM |
| Full pipeline | `scan` | Probe, ports, TLS, posture and templates with a graded report |
| Validation | `validate` | Schema, matcher and regex checks for template files |
| Meta | `help`, `version` | Help and version output |

## Installation

With a Go 1.24 or newer toolchain:

```sh
go install github.com/atg06/vigil/cmd/vigil@latest
```

From source:

```sh
git clone https://github.com/atg06/vigil.git
cd vigil
go build -o vigil ./cmd/vigil
./vigil version
```

Or use the Makefile:

```sh
make build          # ./vigil
make test           # go test ./...
make lint-templates # validate the bundled templates
make release-local  # cross-compile six binaries into dist/
```

The 105 templates are embedded in the binary, so an installed `vigil` works without any template files on disk.

## Quick start

Every network command needs a scope file or an explicit `-authorized` flag. A scope file lists domains, `*.wildcard` entries, CIDR ranges and IPs; a `!` prefix excludes an entry; `#` starts a comment.

```text
example.com
*.example.com
192.0.2.0/24
!admin.example.com
```

Examples (replace the targets with systems you are authorized to test):

```sh
# Probe a web application (status, title, server, tech)
vigil probe -u https://app.example.com -scope scope.txt

# Scan the top 100 ports and the 22 and 443 ports of one host
vigil ports -host 192.0.2.10 -p top100 -scope scope.txt
vigil ports -host 192.0.2.10 -p 22,443 -scope scope.txt

# Subdomains: wordlist brute force plus crt.sh passive lookup
vigil subdomain -d example.com -w subdomains.txt -passive -scope scope.txt

# TLS audit of a host (default port 443)
vigil tls -host example.com:443 -scope scope.txt

# Web posture: headers, cookies, CORS
vigil posture -u https://app.example.com -scope scope.txt

# Templates: run only high and critical detections from the built-in library
vigil templates -u https://app.example.com -scope scope.txt -severity high,critical

# Full pipeline with an HTML report
vigil scan -u https://app.example.com -scope scope.txt -o report.html

# Local commands need no scope file
vigil secrets -path ./myrepo -git-history
vigil deps -path ./myrepo -db ./osv-db
vigil validate -t templates
```

`-authorized` replaces `-scope` when you have confirmed authorization but have no scope file:

```sh
vigil probe -u https://staging.example.com -authorized
```

## Output formats

Use `-format` with `-o` to write a file, or `-format` alone to print to stdout.

| Format | Typical use |
|---|---|
| `table` | Default terminal output |
| `json` | Full findings with evidence, for scripts |
| `jsonl` | One finding per line, for log pipelines |
| `sarif` | SARIF 2.1.0, for GitHub Code Scanning and other SARIF tools |
| `md` | Markdown report |
| `html` | Single-file HTML report with a dark theme and filters |

File extensions also select the format when `-format` is omitted: `.html`, `.sarif`, `.md` and `.jsonl` are written by the report package, while `.json` and unknown extensions keep the legacy rich JSON.

### Upload SARIF to GitHub Code Scanning

```yaml
name: vigil-secrets

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.24'
      - run: go install github.com/atg06/vigil/cmd/vigil@latest
      - name: Scan for secrets
        run: vigil secrets -path . -fail-on none -format sarif -o vigil.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vigil.sarif
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean, or no finding at or above `-fail-on` (default `high`) |
| `1` | A finding at or above `-fail-on` exists (`none` disables this) |
| `2` | Error, such as a bad flag or a missing scope |

## Interface language

```sh
vigil validate -t templates -lang tr
vigil templates -u https://app.example.com -scope scope.txt -lang tr
```

## Templates

Templates are YAML files in a Nuclei-compatible subset. A template describes how to detect a condition and never how to exploit it:

```yaml
id: exposed-git-config
info:
  name: 'Exposed Git repository configuration (.git/config)'
  author: vigil
  severity: high
  description: 'The .git/config file is reachable over HTTP.'
  remediation: 'Deny access to .git in the web server configuration.'
  reference:
    - 'https://cwe.mitre.org/data/definitions/538.html'
  tags: exposure,git,config
http:
  - method: GET
    path:
      - '{{BaseURL}}/.git/config'
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        regex:
          - '\[core\]'
```

The bundled library covers exposed files, misconfigurations, admin panels, technology fingerprints, takeover fingerprints, missing security headers, DNS records (SPF, DMARC, MX, NS, CNAME), TCP service banners and SSL checks. Templates marked `destructive: true` are skipped unless `-include-intrusive` is given. Writing guidance is in [TEMPLATES.md](docs/TEMPLATES.md) ([Turkish](docs/TEMPLATES.tr.md)).

Template lookup order: `-t` first, then the `VIGIL_TEMPLATES` environment variable, then `./templates` next to the binary, then `./templates` in the working directory, then the embedded library.

## Architecture

```text
cmd/vigil          CLI entry point
pkg/cli            command registry, shared flags, exit codes
pkg/scope          scope lock
pkg/netx           rate-limited HTTP client and dialer
pkg/templates      template model, loader, engine (http, dns, tcp, ssl), DSL
pkg/recon/*        ports, subdomain, probe
pkg/audit/*        tlsaudit, webposture
pkg/code/*         secrets, deps
pkg/report         terminal, JSON, JSONL, SARIF, Markdown and HTML output
pkg/workflow       the scan pipeline and grade
internal/yaml      YAML subset parser (no dependencies)
templates/         the embedded detection template library
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the data flow and the feature map.

## Differences from Nuclei

Vigil reads a subset of the Nuclei template format. Templates written for Nuclei may not run unchanged.

Supported: `http` (method, path, headers, body, redirects, `matchers-condition`, word, regex, status, size, dsl and binary matchers, `part`, `negative`, `stop-at-first-match`, regex, kval, json and dsl extractors), `dns` (A, AAAA, CNAME, TXT, MX, NS), `tcp` and `network` (inputs, `read-size`), and `ssl`.

Not supported:

- **YAML anchors and aliases** (`&name` and `*name`). They are not expanded and fail validation.
- **Workflows.**
- **Headless browser templates.**
- **The `code` protocol.** It is ignored with a warning.
- **CAA DNS queries.** The Go standard library cannot resolve CAA records, so the engine skips these blocks and `validate` warns.
- **Interactsh (out-of-band) interactions.** Unknown keys produce a warning and are ignored.
- **Unsafe raw requests.** Templates with `unsafe: true` are not loaded.
- **Other unsupported keys.** `file`, `javascript`, `websocket`, `whois`, `self-contained` and `signature` are reported as unsupported.

Other known limits: DNS lookups cannot distinguish NXDOMAIN from NODATA, because the standard library does not expose the difference.

## Contributing

See [CONTRIBUTING.md](docs/CONTRIBUTING.md). Report vulnerabilities in Vigil itself through the process in [SECURITY.md](docs/SECURITY.md).

## License

[Apache-2.0](LICENSE) (c) 2026 atg06
