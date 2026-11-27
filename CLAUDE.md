# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```sh
go build -o check-certs .          # build (binary is gitignored)
go test ./...                      # all tests; no network needed
go test -run 'TestCheck/expired' . # single test or subtest
go vet ./... && gofmt -l .         # lint
./check-certs -expiring 30 example.com badhost:8443   # run
```

## Architecture

Single `main` package. The only dependency is `golang.org/x/term` (terminal width); everything else is standard library.

- `check.go`: `Checker.Check` takes one URL through parse (`splitOverride` strips an optional `,IP` suffix that replaces DNS; the host still drives SNI and the SAN check) → DNS → TCP connect (tries each resolved IP) → TLS handshake → manual verification. It never returns an error: every problem becomes an `Issue` with an `IssueKind` on the `Result`, and the stage that failed determines which later columns stay empty.
- `main.go`: flag parsing (URLs come from arguments or `-file`, never both), concurrent fan-out (`checkAll` keeps results in input order), the `filter` for `-expiring`/`-exclude-errors`, and output (table and CSV in `main.go`, a standalone HTML page via `html/template` in `html.go`; all three share `row()` for cell text; table and HTML mark override IPs with `*` and add `overrideNote`, CSV leaves the IP unmarked). Exit codes: 0 if no shown row has an issue, 1 if one does, 2 on usage errors.

Things that aren't obvious from a quick read:

- The handshake uses `InsecureSkipVerify` on purpose. Expiry, hostname (`VerifyHostname`) and chain trust (`Verify`) are checked separately afterwards so they can be reported independently. The chain is verified at a time inside the leaf's validity window, so an expired leaf shows up only as "expired" and not also as "not trusted". `-exclude-errors` depends on that distinction (it keeps rows whose only issue is `IssueExpired`).
- `CurvePreferences` deliberately excludes Go's default post-quantum key share. With it, the ClientHello was large enough that some servers (e.g. badssl.com) reset the connection.
- The text table word-wraps the ERRORS column to the terminal width (`writeTable`), but only when stdout is a terminal and at least `minWrapWidth` columns are left; otherwise lines run long. Terminal width comes from `golang.org/x/term` in `termwidth.go`.
- `parseInterspersed` lets flags appear after URLs, which the `flag` package alone does not allow; `--` ends flag parsing.
- Tests in `check_test.go` build a throwaway CA and local TLS listeners, and inject `Checker.Roots` and `Checker.LookupIP` so that nothing touches the real network or the system trust store. New check behavior should be tested the same way.
