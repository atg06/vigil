# Vigil Template Authoring Guide

Vigil templates are YAML files in a **Nuclei-compatible subset**. They describe how to *detect* a condition, never how to exploit it. The library lives in `templates/` (OZ-006) and is validated with `vigil validate -t templates/` and `go run ./internal/tools/yamlcheck`.

## Detection-only principle

Every template must be safe to run against a system you are authorized to test:

- HTTP: only `GET`, `HEAD`, and `OPTIONS`. No request that changes data, no authentication attempts, no payloads that trigger vulnerabilities.
- TCP: only read the banner or send harmless informational commands (`PING`, `stats`, a plain `GET /`). Never log in, even anonymously.
- Large or sensitive resources (heap dumps, backups) are checked with `HEAD` and headers only.
- A match means "this looks present", not "this is exploitable". Take-over and backup templates say "verification required".
- Never reference an invented CVE. Use CWE, OWASP, MDN, RFC, or vendor documentation.

## File layout

```
templates/
  exposures/        exposed files and endpoints
  misconfiguration/ risky defaults, debug modes, open services
  panels/           admin and login interfaces
  technologies/     technology and version fingerprints
  takeovers/        dangling-resource fingerprints
  headers/          missing HTTP security headers
  dns/              DNS record checks
  network/          TCP banners and unauthenticated services
  ssl/              certificate and protocol checks
```

The file name equals the `id` plus `.yaml`. IDs are lowercase words separated by dashes, with a folder prefix: `exposed-`, `misconfig-`, `panel-`, `tech-`, `takeover-`, `header-`, `dns-`, `network-`, `ssl-`.

## Top-level fields

```yaml
id: exposed-git-config
info:
  name: 'Exposed Git repository configuration (.git/config)'
  author: vigil
  severity: high            # info | low | medium | high | critical
  description: 'What was found and why it matters.'
  remediation: 'How to fix it.'
  reference:
    - 'https://cwe.mitre.org/data/definitions/538.html'
  classification:
    cwe-id: CWE-538
  metadata:
    confidence: high
    detection-only: true
  tags: exposure,git,config   # comma separated
http: [...]                 # and/or dns, tcp, ssl
```

Required: `id`, `info.name`, `info.author`, `info.severity`, `info.description`, `info.remediation`, at least one `info.reference`, `info.tags`, and at least one protocol block with matchers.

## Protocol blocks

### http

| Field | Meaning |
|---|---|
| `method` | `GET`, `HEAD`, `OPTIONS` |
| `path` | list of URLs, usually `{{BaseURL}}/...` |
| `headers` | map of request headers |
| `redirects`, `max-redirects` | follow redirects |
| `stop-at-first-match` | stop after the first path that matches |
| `matchers-condition` | `and` or `or` (required with more than one matcher) |
| `matchers`, `extractors` | see below |

### dns

`name: '{{FQDN}}'` (or e.g. `_dmarc.{{FQDN}}`), `type: A|CNAME|MX|NS|TXT|CAA`, matchers use `part: answer`.

### tcp (alias: network)

`host: ['{{Hostname}}:6379']`, `inputs: [{data: "PING\r\n"}]`, `read-size`, matchers on the response. Omit `inputs` to read only the banner.

### ssl

`address: '{{Host}}:{{Port}}'`; matchers of type `dsl` use the fields `tls_version`, `cipher`, `subject_cn`, `expired`, `self_signed`, `mismatched`, `not_after`.

## Matchers

Types: `word`, `regex`, `status`, `size`, `dsl`, `binary`.
Options: `part` (`body`, `header`, `all`, `answer`), `condition` (`and`/`or` for the values inside one matcher), `negative: true`, `case-insensitive: true`, `name`.

DSL functions: `contains`, `contains_all`, `contains_any`, `regex`, `len`, `to_lower`, `status_code`, `body`, `content_length`, `mmh3`, `base64`, `compare_versions`.

Variables: `{{BaseURL}}`, `{{RootURL}}`, `{{Hostname}}`, `{{Host}}`, `{{Port}}`, `{{FQDN}}`.

## Extractors

Types `regex` (with `group`), `kval`, `json`, `dsl`; `internal: true` hides a value from output. Use them for versions, banners, and contact details.

## Reducing false positives

Combine independent signals with `matchers-condition: and`:

1. a status matcher,
2. a content signature specific to the target file or product,
3. for text files, a negative matcher that rejects HTML (`<html`, `<!doctype html`, `<body`), since many sites return a soft-404 page with status 200.

Example:

```yaml
http:
  - method: GET
    path:
      - '{{BaseURL}}/.git/HEAD'
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        regex:
          - '^ref:\s+refs/heads/[\w./-]+\s*$'
      - type: word
        words: ['<html', '<!doctype html']
        condition: or
        negative: true
        case-insensitive: true
```

Quote values with single quotes (`'`); regular expressions then need no extra backslash escaping. Regexes use Go RE2 syntax.

## Contribution rules

1. Write original templates in your own words; do not copy other projects.
2. Keep to detection only (see principle above). Anything destructive needs `destructive: true` and is rejected from the default library.
3. Give every template a description, remediation, and a real reference.
4. Test against a local `httptest` server or fixture, never a live third-party system.
5. Run `go run ./internal/tools/yamlcheck templates` and `vigil validate -t templates/` before submitting; both must report zero errors.
6. Severity reflects impact if the finding is real: information disclosure of secrets is high or critical, version banners are info.
