# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```sh
go build -o check-certs .          # build (binary is gitignored)
go test ./...                      # all tests; no network needed
go test -run 'TestCheck/expired' . # single test or subtest
go vet ./... && gofmt -l .         # lint
./check-certs -expiring 30 example.com badhost:8443   # run
./check-certs -serve -file urls.sample.txt            # web server on :8080

podman build -t check-certs .                         # image (runs go test while building)
podman run -d -p 8080:8080 -v ./urls.sample.txt:/data/urls.txt:ro,Z check-certs -timeout 5s
```

## Architecture

Single `main` package. The only dependency is `golang.org/x/term` (terminal width); everything else is standard library.

- `check.go`: `Checker.Check` takes one URL through parse (`splitOverride` strips an optional `,IP` suffix that replaces DNS; the host still drives SNI and the SAN check) → DNS → TCP connect (tries each resolved IP) → TLS handshake → manual verification. It never returns an error: every problem becomes an `Issue` with an `IssueKind` on the `Result`, and the stage that failed determines which later columns stay empty.
- `serve.go`: `-serve` mode. `reportServer.current` keeps one unfiltered `snapshot` of check results shared by all views, reused for `-cache-ttl` (default 10m). The URL file is still re-read on every request, and a different URL list invalidates the snapshot at once. `GET /report.csv` (the "Download CSV" link) returns the same filtered, sorted rows as the page via `writeCSV`; both handlers share `viewResults`. `POST /refresh` (the "Refresh now" button) forces a new check and 303-redirects back to the view. The mutex is held during a check, so concurrent requests wait for and share it. Checks run detached from the request context so an abandoned page load still fills the cache. Views filter against the current time, not the check time. The query string is parsed into a `viewState` (`days`, `sort`=url|end, `order`=asc|desc; defaults are omitted from URLs), which every link, header and the refresh form carry, so filter and sort survive each other and "Refresh now". `sortResults` sorts a copy (URL by host, then input; end date with no-certificate rows last in both directions). The command-line reports (table, CSV, HTML) also use it, with `defaultView` (by URL), before writing. Redirects and links are relative (`./?days=N`) so the app works behind a proxy sub-path. `-base-path` (validated by `cleanBasePath`, stored without a trailing slash) only changes the mux patterns in `routes`; it also redirects `{base}` to `{base}/` and keeps `/healthz` at the root. `/healthz` is a cheap liveness check. `serve` handles SIGTERM itself because the program is PID 1 in the container.
- `Containerfile`: two-stage build into `distroless/static:nonroot` (it supplies the CA bundle the trust check needs; there is no shell). `ENTRYPOINT` already includes `-serve -file /data/urls.txt`, so options after the image name on `podman run` are appended, and since a repeated flag's last value wins they can override those too. `/data/urls.txt` is meant to be bind-mounted.
- `.github/workflows/release.yml`: on a published release (or manual run with a tag), runs gofmt/vet/tests, cross-compiles six OS/arch targets with `CGO_ENABLED=0` and `-X main.version=$TAG`, and attaches `.tar.gz`/`.zip` archives (with `LICENSE` and a `THIRD_PARTY_NOTICES.txt` generated per target from `go list -deps` and the Go root's `LICENSE`) plus a SHA-256 checksums file using `gh release upload --clobber`.
- `version.go`: `-version` prints `main.version` if set by `-ldflags -X` (release workflow; `VERSION` build arg in the Containerfile), else the Go build info's version (a git pseudo-version for local builds).
- `mail.go`: `-mail-to` emails the report instead of printing it; `run` skips sending (prints a notice, exits 0) when filtering leaves no rows. The HTML part comes from `writeEmailHTML` (`emailhtml.go`), a separate template with inline px styles and `bgcolor` attributes, because many mail clients drop `<style>`, `rem` and media queries; keep it free of those. `htmlRows` shares the row tinting with `html.go`. `buildMessage` writes multipart/alternative (text table, then HTML, both quoted-printable), and `sendMail` uses `net/smtp` without auth, doing STARTTLS (verified) when offered except to loopback hosts. Tests use a minimal fake SMTP server in `mail_test.go`; no real mail server is needed.
- `main.go`: flag parsing (URLs come from arguments or `-file`, never both), concurrent fan-out (`checkAll` keeps results in input order), the `filter` for `-expiring`/`-exclude-errors`, and output (table and CSV in `main.go`, a standalone HTML page via `html/template` in `html.go`; all three share `row()` for cell text; table and HTML mark override IPs with `*` and add `overrideNote`, CSV leaves the IP unmarked). Exit codes: 0 if no shown row has an issue, 1 if one does, 2 on usage errors.

Things that aren't obvious from a quick read:

- The handshake uses `InsecureSkipVerify` on purpose. Expiry, hostname (`VerifyHostname`) and chain trust (`Verify`) are checked separately afterwards so they can be reported independently. The chain is verified at a time inside the leaf's validity window, so an expired leaf shows up only as "expired" and not also as "not trusted". `-exclude-errors` depends on that distinction (it keeps rows whose only issue is `IssueExpired`).
- `-legacy-tls` (`Checker.LegacyTLS`) sets `MinVersion` TLS 1.0 and offers every suite from `tls.CipherSuites()` + `tls.InsecureCipherSuites()`. A connection below TLS 1.2 or using an insecure suite gets `IssueWeakTLS`, which `HasNonExpiryIssue` ignores (so `-exclude-errors` and row tinting don't treat it as a failure) but still counts toward exit status 1. Tests use `testCA.serveWith` to run RSA-key, old-cipher servers.
- `CurvePreferences` deliberately excludes Go's default post-quantum key share. With it, the ClientHello was large enough that some servers (e.g. badssl.com) reset the connection.
- The text table word-wraps the ERRORS column to the terminal width (`writeTable`), but only when stdout is a terminal and at least `minWrapWidth` columns are left; otherwise lines run long. Terminal width comes from `golang.org/x/term` in `termwidth.go`.
- `parseInterspersed` lets flags appear after URLs, which the `flag` package alone does not allow; `--` ends flag parsing.
- Tests in `check_test.go` build a throwaway CA and local TLS listeners, and inject `Checker.Roots` and `Checker.LookupIP` so that nothing touches the real network or the system trust store. New check behavior should be tested the same way.
