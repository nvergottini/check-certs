# check-certs

Checks the TLS certificates of a list of URLs and reports, for each one:

| Column | Contents |
|---|---|
| URL | The URL as given |
| IP ADDRESS | The address connected to (`*` = given with the URL, see [IP overrides](#ip-overrides)) |
| ISSUER | The certificate issuer's common name |
| END DATE | The certificate's expiry date (UTC) |
| ERRORS | Expired certificate, DNS resolution failure, site not reachable, TLS handshake failure, SAN mismatch, not trusted |

It runs as a command-line tool (text table, CSV or HTML) or as a small web server, which can run in a container.

## Install

Download an archive for your platform from the [releases page](../../releases) (Linux, macOS and Windows; amd64 and arm64). Each archive contains the `check-certs` program, this README, `LICENSE`, `THIRD_PARTY_NOTICES.txt` (licenses of the Go standard library and modules compiled in) and `urls.sample.txt`. Verify downloads against the release's `checksums.txt`:

```sh
sha256sum -c --ignore-missing check-certs_*_checksums.txt
```

## Build

Requires Go 1.27 or later.

```sh
go build -o check-certs .
```

## Command-line usage

```sh
./check-certs [options] URL...
./check-certs [options] -file FILE
```

A URL can be a bare host (`example.com`), `host:port` (`example.com:8443`), a full URL (`https://example.com/path`) or an IP address (`192.0.2.1`, `[2001:db8::1]:8443`). The port defaults to 443.

```sh
./check-certs google.com expired.badssl.com wrong.host.badssl.com nonexistent.invalid
```

```
URL                    IP ADDRESS       ISSUER                                         END DATE    ERRORS
---------------------  ---------------  ---------------------------------------------  ----------  ------------------------------------------------------------------------------------------
expired.badssl.com     104.154.89.105   COMODO RSA Domain Validation Secure Server CA  2015-04-12  certificate expired 4246 day(s) ago
google.com             142.251.210.206  WE2                                            2027-01-26  -
nonexistent.invalid    -                -                                              -           DNS resolution failed: no such host
wrong.host.badssl.com  104.154.89.105   YR1                                            2026-12-28  SAN mismatch: certificate is valid for *.badssl.com, badssl.com, not wrong.host.badssl.com
```

Options can go before or after the URLs; `--` ends option parsing.

| Option | Default | Description |
|---|---|---|
| `-expiring N` | off | Show only certificates that are expired or expire within N days. `0` shows only expired ones. |
| `-exclude-errors` | off | Hide URLs with any error other than an expired certificate. |
| `-file PATH` | | Read URLs from a file, one per line (`-` for standard input). Cannot be combined with URLs on the command line. |
| `-format FORMAT` | `table` | `table`, `csv` or `html`. |
| `-timeout DURATION` | `10s` | Time limit per URL for DNS, connect and handshake. |
| `-concurrency N` | `10` | Number of URLs checked at once. |
| `-legacy-tls` | off | Also allow TLS 1.0/1.1 and weak cipher suites so old servers can be checked; see [Old servers](#old-servers). |
| `-mail-to`, `-mail-from`, `-mail-server`, `-mail-subject` | | Email the HTML report; see [Email](#email). |
| `-serve`, `-listen`, `-base-path`, `-cache-ttl` | | Web server mode; see [Web server](#web-server). |
| `-version` | | Print the version and exit. |

Examples:

```sh
# Certificates that are expired or expire in the next 30 days, ignoring unreachable sites etc.
./check-certs -expiring 30 -exclude-errors -file urls.txt

# HTML report to a file
./check-certs -file urls.txt -format html > report.html
```

### URL files

One URL per line. Blank lines and lines starting with `#` are ignored. See [`urls.sample.txt`](urls.sample.txt) for an example covering good sites, broken certificates, an unresolvable host and a closed port.

### IP overrides

To check a specific server instead of the address DNS returns, add its IP address after a comma:

```
www.example.com,10.10.10.10
```

The host name is still used for SNI and to check the certificate's SAN. The report marks the address with `*` and adds a footnote (table and HTML); CSV shows the plain address.

### Old servers

By default, servers that only offer TLS 1.0 or 1.1, or only weak cipher suites such as `TLS_RSA_WITH_AES_128_GCM_SHA256`, fail with `TLS handshake failed`. `-legacy-tls` also offers those, so their certificates can be checked:

```
URL                       IP ADDRESS      ISSUER  END DATE    ERRORS
------------------------  --------------  ------  ----------  ------------------------------------------------------
3des.badssl.com           104.154.89.105  YR1     2026-12-28  weak TLS: TLS 1.2, TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
google.com                172.217.68.113  WE2     2027-01-26  -
static-rsa.badssl.com     104.154.89.105  YR1     2026-12-28  weak TLS: TLS 1.2, TLS_RSA_WITH_AES_256_GCM_SHA384
tls-v1-0.badssl.com:1010  104.154.89.105  YR1     2026-12-28  weak TLS: TLS 1.0, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
```

- It adds the RSA key exchange suites, 3DES and CBC-SHA256 suites, and TLS 1.0/1.1. Modern servers still pick their strongest option, so they are unaffected.
- When a connection uses one of them, the certificate is checked as usual and the ERRORS column notes `weak TLS:` with the protocol and cipher suite, so you can see which servers need upgrading.
- The note counts toward exit status 1, but `-exclude-errors` does not hide it, and it does not tint the row in HTML reports. An expiring certificate on an old server still shows up in `-expiring 30 -exclude-errors`.
- This is safe for a certificate checker: the connection is only used to read the certificate.
- Works in web server mode and in the container too: `podman run ... check-certs -legacy-tls`.

### Output formats

All formats list URLs sorted by host name (so `https://go.dev/doc/` sorts under "g"), not in the order given.

- **table** – aligned text with a divider under the header. When writing to a terminal that is too narrow, long errors wrap within the ERRORS column (if at least 30 columns are left for it); piped output is never wrapped.
- **csv** – one row per URL with a header row.
- **html** – a standalone page. Rows with only an expired certificate are red, rows with other errors yellow. An empty report shows "No certificates found".

### Exit status

| Status | Meaning |
|---|---|
| 0 | No URL in the report has an error |
| 1 | At least one URL in the report has an error |
| 2 | Invalid usage, the URL file could not be read, or the report could not be written or mailed |

The status reflects only the URLs shown after filtering, so `check-certs -expiring 30 -exclude-errors -file urls.txt` exits 1 exactly when something needs renewing, which makes it usable from cron or CI.

### Email

`-mail-to` emails the HTML report instead of printing it. Mail clients that don't show HTML get the text table instead. The email HTML uses inline styles and table attributes rather than a style sheet, so the colored rows also show in clients such as Outlook that drop `<style>` blocks; it has no dark-mode styling.

```sh
./check-certs -file urls.txt -expiring 30 \
  -mail-to "ops@example.com, Security Team <security@example.com>" \
  -mail-from "Cert Checker <certs@example.com>"
```

| Option | Default | Description |
|---|---|---|
| `-mail-to ADDRESSES` | | Comma-separated recipients. Turns on email. |
| `-mail-from ADDRESS` | | Sender address. Required with `-mail-to`. |
| `-mail-server HOST:PORT` | `127.0.0.1:25` | SMTP server to send through. |
| `-mail-subject TEXT` | a summary | Subject line. The default reads like `Certificate report: 20 URLs, 3 with errors`, or with `-expiring 30`, `Certificate report (expired or expiring within 30 days): 3 URLs, 1 with errors`. |

- The server must accept mail without logging in; there is no SMTP authentication. The default suits a local relay such as Postfix.
- If the server offers STARTTLS, the connection is encrypted and the server's certificate is verified. On a loopback address (`127.0.0.1`, `::1`, `localhost`) STARTTLS is skipped, since local relays usually have self-signed certificates and the traffic never leaves the machine.
- The filters apply as usual. If nothing is left to report, no email is sent: it prints `No certificates to report after filtering; no email sent.` and exits 0. Otherwise the exit status still reports whether the mailed report has errors. A failure to send exits 2 with the server's error.
- `-format` and `-serve` cannot be combined with `-mail-to`.

For a daily email of certificates that need attention (sent only on days when there are some), add a cron entry like:

```
0 7 * * * /usr/local/bin/check-certs -file /etc/check-certs/urls.txt -expiring 30 -mail-to ops@example.com -mail-from certs@example.com
```

## Web server

```sh
./check-certs -serve -file urls.txt
```

Then open <http://localhost:8080/>. The page shows the HTML report with links at the top to switch between:

- All certificates
- Expired or expiring within 30 days
- Expired or expiring within 7 days

The table is sorted by URL (by host name, so `https://www.github.com` sorts under "w"). Click the **URL** or **END DATE** header to sort by that column, and click it again to reverse the order. When sorting by end date, URLs without a certificate (DNS failures, unreachable sites) are listed last. The sort is kept when switching views or refreshing, and it is part of the page address (`?sort=end&order=desc`), so a sorted view can be bookmarked.

Check results are cached and shared by all three views. The page shows when the certificates were checked and when the cache expires, and the **Refresh now** button checks everything again immediately. The URL file is re-read on every page load, so adding or removing URLs takes effect on the next load without restarting.

| Option | Default | Description |
|---|---|---|
| `-listen ADDRESS` | `:8080` | Address to listen on. |
| `-base-path PATH` | `/` | URL path to serve the app under, e.g. `/certs`. See [Base path](#base-path). |
| `-cache-ttl DURATION` | `10m` | How long to reuse check results. `0` disables caching. |

`-exclude-errors`, `-timeout` and `-concurrency` also apply. `-expiring`, `-format` and URLs on the command line cannot be used with `-serve`.

**Download CSV** saves the rows currently shown, with the same view and sort, as a CSV file named after the check time (for example `check-certs-20261208-1430.csv`). It uses the cached results, like the page. The file is also available directly at `report.csv`, taking the same query parameters as the page, e.g. `curl -O -J 'http://localhost:8080/report.csv?days=30'`.

`GET /healthz` returns `ok` for health checks. The server shuts down cleanly on SIGTERM or Ctrl-C.

### Base path

By default the app is served at `/`. To serve it under another path, for example behind a reverse proxy that forwards `https://tools.example.com/certs/` to the server without removing `/certs`, use `-base-path`:

```sh
./check-certs -serve -file urls.txt -base-path /certs
```

The report is then at `http://localhost:8080/certs/`. `/certs` without the trailing slash redirects there, and everything else outside `/certs/` returns 404. The health check answers at both `/certs/healthz` and `/healthz`, so a container health check that calls the server directly works either way.

The path may contain letters, digits, `-`, `.`, `_`, `~` and `/`.

If your proxy removes the prefix before forwarding, you don't need `-base-path`: the page's links are relative, so it works under any prefix as long as the address ends with a slash.

A page load that triggers a check takes as long as the slowest URL, up to `-timeout`.

## Container

The [`Containerfile`](Containerfile) builds the program (running the tests along the way) into a minimal distroless image that runs as a non-root user and serves `/data/urls.txt`.

Build the image:

```sh
podman build -t check-certs .
```

Add `--build-arg VERSION=v1.2.3` to set the version that `-version` reports (otherwise `dev`).

Run it with your URL file bind-mounted:

```sh
podman run -d --name check-certs -p 8080:8080 \
  -v ./urls.txt:/data/urls.txt:ro,Z \
  check-certs
```

Then open <http://localhost:8080/>.

Options after the image name are passed to `check-certs`:

```sh
podman run -d --name check-certs -p 8080:8080 \
  -v ./urls.txt:/data/urls.txt:ro,Z \
  check-certs -timeout 5s -concurrency 20 -cache-ttl 30m
```

The image already runs `check-certs -serve -file /data/urls.txt`; when an option is repeated, the last value wins, so `-file` and `-listen` can be overridden too.

Notes:

- `:Z` relabels the file for SELinux and is harmless on systems without it. `:ro` mounts it read-only.
- Mount a single file as shown, or a directory with `-v ./config:/data:ro,Z` if your editor replaces the file when saving (some editors do, which a single-file bind mount does not follow).
- The container exits at startup with an error in `podman logs check-certs` if `/data/urls.txt` is missing.
- `podman stop check-certs` stops it cleanly.

## Custom CA certificates

The "not trusted" check uses the system's trusted CA certificates. To trust other CAs, such as an internal company CA, use the standard `SSL_CERT_DIR` and `SSL_CERT_FILE` environment variables. These work on Linux and other Unix systems except macOS, which always uses the system keychain, and therefore in the container.

Certificates must be PEM files. A file may contain several certificates. Every file in an `SSL_CERT_DIR` directory is read, whatever its name.

### Add CAs to the public ones

Put your CA certificates in a directory and point `SSL_CERT_DIR` at it. Public sites stay trusted.

```sh
SSL_CERT_DIR=./ca-certs ./check-certs -file urls.txt
```

In the container:

```sh
podman run -d --name check-certs -p 8080:8080 \
  -v ./urls.txt:/data/urls.txt:ro,Z \
  -v ./ca-certs:/certs:ro,Z -e SSL_CERT_DIR=/certs \
  check-certs
```

### Replace the trusted CAs

To trust only your own CAs, mount your bundle over the image's bundle:

```sh
podman run -d --name check-certs -p 8080:8080 \
  -v ./urls.txt:/data/urls.txt:ro,Z \
  -v ./my-ca-bundle.pem:/etc/ssl/certs/ca-certificates.crt:ro,Z \
  check-certs
```

Outside the container, or as an alternative to the mount, set both variables. `SSL_CERT_DIR` must point at a directory that doesn't exist or is empty:

```sh
SSL_CERT_FILE=./my-ca-bundle.pem SSL_CERT_DIR=/nonexistent ./check-certs -file urls.txt
```

`SSL_CERT_FILE` on its own does **not** replace the system CAs, because the certificates in the default directory (`/etc/ssl/certs`, which holds the image's bundle) are still loaded. On its own it adds CAs, like `SSL_CERT_DIR`.

### Changing the CAs

The CA certificates are loaded once, at the first check. After changing them, restart the web server or container (`podman restart check-certs`).

## Releases

Publishing a GitHub release runs [`.github/workflows/release.yml`](.github/workflows/release.yml). It runs the tests, builds static binaries for six platforms from the release's tag (with the tag as the `-version`), and attaches them to the release with a checksums file. To rebuild an existing release, run the **Release** workflow manually from the Actions tab and enter its tag; existing files are replaced.

## Development

```sh
go test ./...        # tests use a throwaway CA and local TLS servers; no network needed
go vet ./...
gofmt -l .
```

## License

MIT. See [LICENSE](LICENSE).
