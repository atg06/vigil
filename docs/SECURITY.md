# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities in Vigil privately through **GitHub Security Advisories**:

<https://github.com/atg06/vigil/security/advisories/new>

Do not open a public issue, pull request or discussion for a security problem.

When you report, please include:

- the Vigil version (`vigil version`) and your operating system;
- the command and flags you ran, with any target details removed;
- the expected and the actual behaviour;
- a minimal reproduction, ideally against a local test server.

Please do not test against systems you do not own or have permission to test. Reproductions should use `httptest`, a local listener or fake data.

We aim to acknowledge a report within a few days, to agree on a fix and disclosure timeline with the reporter, and to credit the reporter in the advisory unless they ask not to be named.

## Supported versions

Vigil is pre-1.0. Security fixes land on the default branch and in the next tagged release.

## Vigil's own security design

Vigil is a tool that sends network traffic, so it has been designed to limit the harm it can cause, even when it is misused or when its inputs are hostile.

- **Scope lock.** Every network-facing command refuses to run unless the target is allowed by a scope file (`-scope`) or the operator explicitly confirms authorization (`-authorized`). Targets outside the scope are refused before any request is sent. Scope files support exclusions (`!`).
- **Redirect and URL guard.** The template engine checks each redirect target and each absolute URL that a template introduces against the same scope rules. Cross-host redirects are followed only when the scope allows them, and `host-redirects` keeps a block on its own host.
- **Detection only.** The bundled library and the engine accept only read-style requests by default (GET, HEAD, OPTIONS). Templates with `destructive: true` are skipped unless `-include-intrusive` is given. Templates with `unsafe: true` raw requests are rejected at load time.
- **Bounded load.** Requests are rate limited (`-rl`, default 50 per second) and concurrency is bounded (`-c`, default 25). Payload-driven requests are capped at 1000 per block. Responses are size-limited, and the response cache is bounded (64 MiB by default).
- **Evidence limits.** Findings keep at most 2 KB of evidence, so reports do not retain large response bodies.
- **Secret handling.** The secret scanner masks matched values in its output, and does not send scanned content anywhere.
- **Offline data.** Dependency matching uses a local OSV database that you supply. Subdomain enumeration can use the crt.sh passive source only when you pass `-passive`.
- **Parsing hardening.** The YAML subset parser and the template loader are covered by tests for malformed input (see `internal/yaml` and `pkg/templates/testdata`).
- **No hidden network calls.** Local commands (`secrets`, `deps`, `validate`) do not send network traffic.

Known limits: Vigil does not authenticate to targets, does not verify exploitability, and can report false positives or miss issues. Results are indicators for a human to review. The DNS resolver cannot distinguish NXDOMAIN from NODATA, and CAA records are skipped.

If you find a case where one of these guarantees does not hold, please report it as described above.
