# Contributing to Vigil

Thank you for helping improve Vigil. This guide covers the development setup, the test commands, the OZ identifier rule, template contributions and code style.

Vigil is a detection-only tool. Changes that add exploitation, destructive requests, or testing against systems that the author is not authorized to test will not be accepted.

## Development environment

- Go 1.24 or newer. The module has no third-party dependencies, so `go build` needs nothing else.
- `make` is optional but recommended; the commands below are the same without it.
- On Windows, run the commands in Git Bash or PowerShell. The race detector needs a C toolchain, so on Windows `go test -race` is skipped in CI.

```sh
git clone https://github.com/atg06/vigil.git
cd vigil
go build -o vigil ./cmd/vigil
./vigil help
```

## Test commands

| Task | Command |
|---|---|
| Build | `make build` or `go build -o vigil ./cmd/vigil` |
| All tests | `make test` or `go test ./...` |
| Race detector | `make race` or `go test -race ./...` |
| Static checks | `make vet` or `go vet ./...` |
| Format | `make fmt` (writes) or `make fmt-check` (fails on differences) |
| Template library | `make lint-templates` |
| Cross-compile | `make release-local` (six binaries under `dist/`) |

Before opening a pull request, run `make fmt-check vet test lint-templates`. CI runs the same checks on Ubuntu, macOS and Windows.

## Tests

- Tests must use local servers (`net/http/httptest`, local listeners) or fixture files. A test must never reach a live third-party host, and must not depend on the internet.
- Use fake secrets and fake data. Secret-rule tests use values that look real but are invalid.
- Test names follow the OZ rule: `TestOZ<nnn>_<Description>`, for example `TestOZ016_CleanAppHighGrade`.

## OZ identifier rule

Every feature in [ARCHITECTURE.md](ARCHITECTURE.md) has an identifier (OZ-001 to OZ-018).

- Add a `// OZ-xxx` comment on the package or on the function that implements the feature.
- Name the test for that feature `TestOZxxx_...`.
- A feature without a test is not done.
- Use an existing OZ identifier when a change extends a feature. Open a new identifier only for a new feature, and document it in ARCHITECTURE.md in the same change.

## Template contributions

Templates live in `templates/<category>/` and are YAML files in the Nuclei-compatible subset. The full guide is in [TEMPLATES.md](TEMPLATES.md) ([Turkish](TEMPLATES.tr.md)). The short version:

1. **Detection only.** HTTP templates use `GET`, `HEAD` or `OPTIONS`. TCP templates only read banners or send harmless informational commands. A match means "this looks present", never "this is exploitable".
2. **No destructive or intrusive requests.** Anything that changes state, sends payloads or attempts authentication is rejected from the default library.
3. **Original text.** Write descriptions and remediation in your own words. Do not copy text from other projects.
4. **Real references.** Cite CWE, OWASP, MDN, RFCs or vendor documentation. Never invent a CVE identifier.
5. **Reduce false positives.** Combine a status matcher with a content signature, and reject soft-404 HTML for text files.
6. **File name equals the id.** Use the category prefix: `exposed-`, `misconfig-`, `panel-`, `tech-`, `takeover-`, `header-`, `dns-`, `network-`, `ssl-`.
7. **Validate.** Both of these must report zero errors:

   ```sh
   ./vigil validate -t templates
   go run ./internal/tools/yamlcheck templates
   ```

## Code style

- Format with `gofmt`. CI fails when `gofmt -l .` reports any file.
- `go vet ./...` must be clean.
- Keep packages dependency-free. Use the standard library, and do not add a `require` line to `go.mod` without discussing it in an issue first.
- Keep user-facing messages in `pkg/i18n` (both `en` and `tr`), not hard-coded in commands.
- Keep the comments and documentation in English.
- Do not commit binaries, `dist/`, reports or coverage files. `.gitignore` covers them.

## Pull requests

- Keep one change per pull request.
- Describe what the change does, which OZ identifier it touches, and how you tested it.
- Changes to scope handling, the template engine's safety layers, or the default-off behaviour of destructive templates need a security review. Mention this in the pull request.

## Reporting vulnerabilities

Do not open a public issue for a security problem in Vigil. Follow [SECURITY.md](SECURITY.md).
