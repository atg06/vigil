# Architecture

This document describes how Vigil is organized: its packages, how findings move from the modules to the reports, how the template engine works, and which package implements which feature (OZ identifier).

## Design principles

- **One binary, no dependencies.** The module has no `require` lines. The YAML parser is internal (`internal/yaml`).
- **Detection only.** Templates and modules observe; none of them exploit. Requests that change server state are refused by default (see the template engine below).
- **Scope before traffic.** Every network-facing command checks its targets against a scope lock before the first request.
- **Every finding carries evidence.** Findings hold a truncated request/response excerpt (max 2 KB), so each result can be checked by hand.
- **Every feature has an OZ identifier.** Code carries `// OZ-xxx` comments and tests are named `TestOZxxx_...`.

## Package map

| Path | Feature | Responsibility |
|---|---|---|
| `cmd/vigil` | OZ-018 | Process entry point, command wiring |
| `pkg/cli` | OZ-018 | Command registry, shared flags, exit codes |
| `internal/yaml` | OZ-001 | YAML subset parser (maps, lists, block and flow styles, quoting, scalars) |
| `pkg/scope` | OZ-002 | Scope file parser (domains, `*.wildcard`, CIDR, IP, `!` exclusion) and guard |
| `pkg/netx` | OZ-003 | Token-bucket rate limiter, timeouts, redirect control, body size limit, User-Agent |
| `pkg/i18n` | OZ-015 | English and Turkish message catalogs |
| `pkg/templates` | OZ-004, OZ-005 | Template model, loader, engine, matchers, extractors, http/dns/tcp/ssl protocols |
| `pkg/templates/dsl` | OZ-004 | Expression language used by dsl matchers and extractors |
| `pkg/templates/lint` | OZ-017 | Schema validation used by `vigil validate` |
| `templates/` | OZ-006 | Embedded detection template library (105 files) |
| `pkg/recon/ports` | OZ-007 | TCP connect scanner, port specs, banner grabbing, service guess |
| `pkg/recon/subdomain` | OZ-008 | Wordlist DNS brute force, wildcard detection, crt.sh passive source |
| `pkg/recon/probe` | OZ-009 | HTTP probe, title, server, redirect chain, technology signatures |
| `pkg/audit/tlsaudit` | OZ-010 | TLS protocol versions, cipher suites, certificate checks, HSTS, grade |
| `pkg/audit/webposture` | OZ-011 | Security headers, cookie flags, CORS, CSP analysis, score |
| `pkg/code/secrets` | OZ-012 | Secret rules, Shannon entropy, `.vigilignore`, git history, value masking |
| `pkg/code/deps` | OZ-013 | Lock file parsers, OSV matching, version range comparison, CycloneDX SBOM |
| `pkg/report` | OZ-014 | Terminal table, JSON, JSONL, SARIF 2.1.0, Markdown, single-file HTML, grade |
| `pkg/workflow` | OZ-016 | `vigil scan` pipeline and combined score |
| `pkg/core` | shared | `Severity`, `Finding`, `Sink`, `Options`. Used by every module |
| `internal/tools/yamlcheck` | OZ-006 | Developer tool that checks the template library with `internal/yaml` |

## Data flow

```text
  targets (-u, -host, -path, -d)
        |
        v
  pkg/scope Guard.Check  ---- refused: exit 2, no traffic
        |
        v
  module (probe | ports | tlsaudit | webposture | secrets | deps | subdomain | templates)
        |  builds core.Finding {ID, Name, Module, Severity, Target, Matched, Evidence, ...}
        v
  core.Sink.Emit(f)            (concurrency-safe; one sink per command)
        |
        v
  pkg/report  (table | json | jsonl | sarif | md | html)  -->  stdout or -o file
        |
        v
  pkg/cli.ExitCodeFor(findings)   0 clean, 1 at/above -fail-on, 2 error
```

`core.Finding` is the only shared result type. Modules do not know about output formats, and report writers do not know about modules. `pkg/workflow` runs several modules in sequence, collects their findings in one sink, and computes the combined grade with `pkg/report.Grade`, which is the single source of truth for the A to F scale.

Each module keeps its own grade where it needs one. `pkg/audit/tlsaudit` and `pkg/audit/webposture` report their own scores, and the scan-level grade is computed separately.

## Template engine

`pkg/templates` runs one `Engine` for each command. The engine executes every template against every target, and each template block (http, dns, tcp/network, ssl) goes through the same steps:

1. **Load.** `load.go` reads YAML files (or the embedded FS) and builds `Template` values. `model.go` checks structure and compiles matchers and regexes.
2. **Select.** Templates are filtered by `-id`, `-tags`, `-etags`, `-severity` and `destructive`. Destructive templates and non-GET/HEAD/OPTIONS methods need `-include-intrusive`, and `unsafe: true` templates are never loaded. Payload-driven requests are capped at 1000 per block.
3. **Guard.** Before any request the engine calls `Guard` (the scope check) with the target and with every absolute URL a template or redirect introduces. Without a guard those requests are refused. A redirect to another host is followed only if the scope allows it; `host-redirects` limits a block to the same host.
4. **Rate limit.** Requests pass through the `netx` token bucket (`-rl`, default 50 per second). Concurrency is set by `-c` (default 25).
5. **Cache.** `cache.go` provides a size-bounded, single-flight cache (default 64 MiB). The first caller for a key sends the request; concurrent callers wait for it; later callers reuse the stored response. Keys are per request for http, per name and record type for dns, and per address for network blocks. While an entry stays in the cache, its request is sent only once, even when several templates need it.
6. **Match and extract.** `matchers.go` evaluates word, regex, status, size, dsl and binary matchers with `matchers-condition`, `part`, `negative` and `case-insensitive`. Extractors (regex, kval, json, dsl) feed values back into the template variables.
7. **Emit.** A matched block becomes a `core.Finding` with a truncated request and response as evidence. `stop-at-first-match` ends a block after its first hit.

Safety layers, in order of enforcement:

| Layer | Where | Effect |
|---|---|---|
| Scope lock | `pkg/scope`, CLI `Guard()` | Refuses targets outside the scope file, or any target when neither `-scope` nor `-authorized` is given |
| Redirect and URL guard | `pkg/templates` engine `Guard` | Same check for redirects and absolute URLs found inside templates |
| Method allow-list | `pkg/templates/lint`, engine | Only GET, HEAD and OPTIONS are normal; other methods need `destructive` and `-include-intrusive` |
| Destructive default-off | `pkg/templates` selection | `destructive: true` templates are skipped unless `-include-intrusive` is given |
| Unsafe rejection | `model.go` | `unsafe: true` raw requests are rejected at load time |
| Rate and concurrency limits | `pkg/netx`, `-rl`, `-c` | Bounded request rate and in-flight requests |
| Evidence limit | `core.Finding` | Evidence is truncated to 2 KB |

## Feature map

| OZ | Feature | Package or file |
|---|---|---|
| OZ-001 | YAML subset parser | `internal/yaml` |
| OZ-002 | Scope lock | `pkg/scope` |
| OZ-003 | Rate-limited HTTP client and dialer | `pkg/netx` |
| OZ-004 | Template engine: HTTP, DSL, matchers, extractors | `pkg/templates` (`http.go`, `matchers.go`), `pkg/templates/dsl` |
| OZ-005 | DNS, TCP and SSL protocols | `pkg/templates` (`dns.go`, `network.go`, `ssl.go`) |
| OZ-006 | Detection template library | `templates/`, `internal/tools/yamlcheck` |
| OZ-007 | Port scanner | `pkg/recon/ports` |
| OZ-008 | Subdomain enumeration | `pkg/recon/subdomain` |
| OZ-009 | HTTP probe and technology detection | `pkg/recon/probe` |
| OZ-010 | TLS audit | `pkg/audit/tlsaudit` |
| OZ-011 | Web posture audit | `pkg/audit/webposture` |
| OZ-012 | Secret scanner | `pkg/code/secrets` |
| OZ-013 | Dependency vulnerability matching | `pkg/code/deps` |
| OZ-014 | Reporting | `pkg/report` |
| OZ-015 | Internationalization | `pkg/i18n` |
| OZ-016 | `vigil scan` pipeline | `pkg/workflow` |
| OZ-017 | `vigil validate` | `pkg/templates/lint` |
| OZ-018 | CLI | `cmd/vigil`, `pkg/cli` |

## Testing layout

- Unit tests live next to the code they cover.
- Network tests use `net/http/httptest` or a local listener, never a live third-party host.
- Fixtures sit in `testdata/` (for example `pkg/code/deps/testdata`, `pkg/templates/testdata`).
- `templates/` is checked by `make lint-templates`, which runs `vigil validate` and `internal/tools/yamlcheck`.
