// Command check-certs checks the TLS certificates of a list of URLs and prints
// a report of issuer, expiry date and any problems found.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
	"unicode/utf8"
)

const usageText = `Usage: check-certs [options] URL...
       check-certs [options] -file FILE
       check-certs -serve -file FILE [-listen ADDR] [options]

Checks the TLS certificate of each URL and prints a report. A URL may be a bare
host (example.com), host:port (example.com:8443) or a full URL
(https://example.com:8443/path). The port defaults to 443.

With -file, URLs are read from FILE (or standard input if FILE is "-"), one per
line. Blank lines and lines starting with # are ignored. -file cannot be
combined with URLs on the command line.

To connect to a specific IP address instead of resolving the host with DNS,
append it after a comma: www.example.com,10.10.10.10. The host name is still
used for SNI and for checking the certificate's SAN. The report shows the URL
without the override and marks the IP address with a "*".

With -serve, check-certs runs a web server (port 8080 by default) instead of
printing a report. The page shows an HTML report, with links at the top to
show all certificates or only those expired or expiring within 30 or 7 days.
Check results are cached for -cache-ttl (10 minutes by default); the "Refresh
now" button checks everything again. FILE is re-read on every page load, and
a change to its URLs is picked up immediately. -expiring and -format do not
apply with -serve; -exclude-errors, -timeout and -concurrency do.

With -mail-to, the HTML report is emailed (with the text table as a plain-text
alternative) instead of printed, unless filtering leaves nothing to report,
in which case no email is sent. -mail-from is required; -mail-server defaults
to 127.0.0.1:25. STARTTLS is used when the server offers it, except on
loopback addresses. There is no SMTP authentication.

-legacy-tls lets old servers that only offer TLS 1.0/1.1 or weak cipher suites
(RSA key exchange such as TLS_RSA_WITH_AES_128_GCM_SHA256, 3DES, CBC-SHA256)
be checked. Their certificates are checked as usual, and the ERRORS column
gets a "weak TLS" note naming the protocol and cipher suite. That note counts
toward exit status 1 but is not hidden by -exclude-errors.

Exit status: 0 if no reported URL has an error, 1 if any does, 2 on bad usage
or if the report could not be written or mailed.

Options:
`

// filter decides which results appear in the report.
type filter struct {
	expiringWithin int  // days; negative disables the filter
	excludeErrors  bool // drop results with any issue other than an expired certificate
}

func (f filter) keep(r Result, now time.Time) bool {
	if f.excludeErrors && r.HasNonExpiryIssue() {
		return false
	}
	if f.expiringWithin >= 0 {
		if !r.HasCert() {
			return false
		}
		cutoff := now.Add(time.Duration(f.expiringWithin) * 24 * time.Hour)
		if r.NotAfter.After(cutoff) {
			return false
		}
	}
	return true
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-certs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
	}
	expiring := fs.Int("expiring", -1, "show only certificates that are expired or expire within `N` days (0 = expired only)")
	excludeErrors := fs.Bool("exclude-errors", false, "hide URLs with errors other than an expired certificate")
	timeout := fs.Duration("timeout", 10*time.Second, "time limit per URL for DNS, connect and handshake")
	concurrency := fs.Int("concurrency", 10, "number of URLs to check at once")
	format := fs.String("format", "table", "output format: table, csv or html")
	file := fs.String("file", "", "read URLs from `path`, one per line (\"-\" for standard input)")
	serveMode := fs.Bool("serve", false, "run a web server that shows the report for the URLs in -file")
	listen := fs.String("listen", ":8080", "`address` for -serve to listen on")
	basePath := fs.String("base-path", "/", "URL `path` for -serve to serve the app under, e.g. /certs (for a reverse proxy that does not strip the prefix)")
	cacheTTL := fs.Duration("cache-ttl", 10*time.Minute, "how long -serve reuses check results before checking again (0 = never cache)")
	mailTo := fs.String("mail-to", "", "email the HTML report to these comma-separated `addresses` instead of printing a report")
	mailFrom := fs.String("mail-from", "", "sender `address` for -mail-to")
	mailServer := fs.String("mail-server", "127.0.0.1:25", "SMTP server `host:port` for -mail-to")
	mailSubject := fs.String("mail-subject", "", "subject for -mail-to (default: a summary such as \"Certificate report: 20 URLs, 3 with errors\")")
	legacyTLS := fs.Bool("legacy-tls", false, "also allow TLS 1.0/1.1 and weak cipher suites (e.g. TLS_RSA_WITH_AES_128_GCM_SHA256) to check old servers; connections that use them get a \"weak TLS\" note")
	showVersion := fs.Bool("version", false, "print the version and exit")
	urls, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "check-certs", versionString())
		return 0
	}
	if *concurrency < 1 {
		*concurrency = 1
	}
	mailOpts, err := parseMailOptions(*mailTo, *mailFrom, *mailServer, *mailSubject)
	if err != nil {
		fmt.Fprintf(stderr, "check-certs: %v\n", err)
		return 2
	}
	if mailOpts != nil {
		var bad string
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "format" || f.Name == "serve" {
				bad = f.Name
			}
		})
		if bad != "" {
			fmt.Fprintf(stderr, "check-certs: -%s cannot be used with -mail-to\n", bad)
			return 2
		}
	}
	checker := newChecker(*timeout)
	checker.LegacyTLS = *legacyTLS
	if *serveMode {
		return runServe(fs, urls, *file, *listen, *basePath, checker, *concurrency, *excludeErrors, *cacheTTL, stderr)
	}
	if *file != "" {
		if len(urls) > 0 {
			fmt.Fprintln(stderr, "check-certs: -file cannot be combined with URLs on the command line")
			return 2
		}
		urls, err = readURLFile(*file, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "check-certs: %v\n", err)
			return 2
		}
		if len(urls) == 0 {
			fmt.Fprintf(stderr, "check-certs: no URLs in %s\n", *file)
			return 2
		}
	}
	if len(urls) == 0 {
		fs.Usage()
		return 2
	}
	if *format != "table" && *format != "csv" && *format != "html" {
		fmt.Fprintf(stderr, "check-certs: unknown format %q (want table, csv or html)\n", *format)
		return 2
	}
	results := checkAll(context.Background(), checker, urls, *concurrency)

	now := checker.Now()
	f := filter{expiringWithin: *expiring, excludeErrors: *excludeErrors}
	var shown []Result
	for _, r := range results {
		if f.keep(r, now) {
			shown = append(shown, r)
		}
	}

	// Every format uses the web page's default order: by URL (host name).
	sortResults(shown, defaultView)
	if mailOpts != nil && len(shown) == 0 {
		// Nothing left after filtering is not an error: there is nothing to
		// report, so don't send an empty email.
		fmt.Fprintln(stdout, "No certificates to report after filtering; no email sent.")
		return 0
	}
	if mailOpts != nil {
		err = mailReport(mailOpts, shown, now, *timeout, *expiring)
	} else {
		err = writeReport(stdout, *format, shown, now)
	}
	if err != nil {
		fmt.Fprintf(stderr, "check-certs: %v\n", err)
		return 2
	}

	for _, r := range shown {
		if len(r.Issues) > 0 {
			return 1
		}
	}
	return 0
}

// mailReport emails the HTML report, with the text table as the plain-text
// alternative.
func mailReport(o *mailOptions, shown []Result, now time.Time, timeout time.Duration, expiringWithin int) error {
	var html, text bytes.Buffer
	if err := writeEmailHTML(&html, shown, now); err != nil {
		return err
	}
	if err := writeTable(&text, shown, 0); err != nil {
		return err
	}
	subject := o.subject
	if subject == "" {
		subject = defaultSubject(shown, expiringWithin)
	}
	msg, err := buildMessage(o, subject, html.Bytes(), text.Bytes(), now)
	if err != nil {
		return err
	}
	if err := sendMail(o, msg, max(timeout, 30*time.Second)); err != nil {
		return fmt.Errorf("sending mail via %s: %v", o.server, err)
	}
	return nil
}

// writeReport prints the report to stdout in the given format.
func writeReport(stdout io.Writer, format string, shown []Result, now time.Time) error {
	var err error
	switch format {
	case "csv":
		err = writeCSV(stdout, shown)
	case "html":
		err = writeHTML(stdout, shown, now, nil)
	default:
		termWidth := 0
		if f, ok := stdout.(*os.File); ok {
			termWidth = terminalWidth(f)
		}
		err = writeTable(stdout, shown, termWidth)
	}
	return err
}

// runServe validates the -serve options and runs the web server.
func runServe(fs *flag.FlagSet, urls []string, file, listen, basePath string, checker *Checker, concurrency int, excludeErrors bool, cacheTTL time.Duration, stderr io.Writer) int {
	usageErr := func(msg string) int {
		fmt.Fprintf(stderr, "check-certs: %s\n", msg)
		return 2
	}
	if len(urls) > 0 {
		return usageErr("-serve reads URLs from -file; it cannot be combined with URLs on the command line")
	}
	if file == "" || file == "-" {
		return usageErr("-serve needs -file with the path of a URL file")
	}
	var bad error
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "expiring" || f.Name == "format" {
			bad = fmt.Errorf("-%s cannot be used with -serve; the web page chooses the view", f.Name)
		}
	})
	if bad != nil {
		return usageErr(bad.Error())
	}
	// Fail at startup, not on the first request, if the file is missing
	// (for example because the bind mount was left out).
	if _, err := readURLFile(file, nil); err != nil {
		return usageErr(err.Error())
	}

	base, err := cleanBasePath(basePath)
	if err != nil {
		return usageErr(err.Error())
	}
	s := &reportServer{
		basePath:      base,
		checker:       checker,
		file:          file,
		concurrency:   concurrency,
		excludeErrors: excludeErrors,
		ttl:           max(cacheTTL, 0),
		logw:          stderr,
	}
	if err := serve(listen, s); err != nil {
		fmt.Fprintf(stderr, "check-certs: %v\n", err)
		return 1
	}
	return 0
}

// readURLFile reads one URL per line from path, or from stdin if path is "-".
// Surrounding whitespace is trimmed; blank lines and # comments are skipped.
func readURLFile(path string, stdin io.Reader) ([]string, error) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var urls []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %v", path, err)
	}
	return urls, nil
}

// parseInterspersed parses flags that may appear before, between or after
// positional arguments, which the flag package alone does not allow.
// Everything after a "--" argument is treated as positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// checkAll checks every URL using up to n workers and returns results in
// input order.
func checkAll(ctx context.Context, c *Checker, urls []string, n int) []Result {
	results := make([]Result, len(urls))
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = c.Check(ctx, u)
		}()
	}
	wg.Wait()
	return results
}

var header = []string{"URL", "IP ADDRESS", "ISSUER", "END DATE", "ERRORS"}

// Indexes into header (and row) of the columns the web page can sort by.
const (
	colURL = 0
	colEnd = 3
)

// overrideNote explains the "*" that marks an IP address given with the URL.
const overrideNote = "* IP address given with the URL instead of looked up with DNS."

// anyIPGiven reports whether any result shows an IP address from an override.
func anyIPGiven(results []Result) bool {
	for _, r := range results {
		if r.IPGiven && r.IP != "" {
			return true
		}
	}
	return false
}

// row returns the report cells for r. If markIP is true, an IP address from a
// ",IP" override gets a "*" suffix.
func row(r Result, markIP bool) []string {
	end := ""
	if r.HasCert() {
		end = r.NotAfter.UTC().Format(time.DateOnly)
	}
	msgs := make([]string, len(r.Issues))
	for i, is := range r.Issues {
		msgs[i] = is.Message
	}
	ip := r.IP
	if markIP && r.IPGiven && ip != "" {
		ip += "*"
	}
	return []string{r.Input, ip, r.Issuer, end, strings.Join(msgs, "; ")}
}

// minWrapWidth is the narrowest the ERRORS column may be wrapped to. If the
// terminal leaves less room than this, long errors run past the edge instead.
const minWrapWidth = 30

// writeTable writes the aligned text report. If termWidth is positive and the
// table would be wider than that, long messages in the last (ERRORS) column
// are word-wrapped onto continuation lines so that the table fits, as long as
// that leaves the column at least minWrapWidth wide.
func writeTable(w io.Writer, results []Result, termWidth int) error {
	const pad = 2 // spaces between columns
	last := len(header) - 1

	rows := make([][]string, len(results))
	for i, r := range results {
		rows[i] = row(r, true)
		for j, c := range rows[i] {
			if c == "" {
				rows[i][j] = "-"
			}
		}
	}

	widths := make([]int, len(header))
	for j, h := range header {
		widths[j] = utf8.RuneCountInString(h)
		for _, cols := range rows {
			widths[j] = max(widths[j], utf8.RuneCountInString(cols[j]))
		}
	}

	// Width left for the ERRORS column once the other columns are laid out.
	wrapAt := 0
	if termWidth > 0 {
		used := 0
		for _, wd := range widths[:last] {
			used += wd + pad
		}
		if avail := termWidth - used; avail >= minWrapWidth && widths[last] > avail {
			wrapAt = avail
			widths[last] = avail
		}
	}

	divider := make([]string, len(header))
	for j, wd := range widths {
		divider[j] = strings.Repeat("-", wd)
	}

	tw := tabwriter.NewWriter(w, 0, 0, pad, ' ', 0)
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	fmt.Fprintln(tw, strings.Join(divider, "\t"))
	blank := strings.Repeat("\t", last) // empty cells before a continuation line
	for _, cols := range rows {
		lines := []string{cols[last]}
		if wrapAt > 0 {
			lines = wrapText(cols[last], wrapAt)
		}
		cols[last] = lines[0]
		fmt.Fprintln(tw, strings.Join(cols, "\t"))
		for _, l := range lines[1:] {
			fmt.Fprintln(tw, blank+l)
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if anyIPGiven(results) {
		_, err := fmt.Fprintf(w, "\n%s\n", overrideNote)
		return err
	}
	return nil
}

// wrapText splits s into lines of at most width runes, breaking at spaces.
// A word longer than width is split across lines.
func wrapText(s string, width int) []string {
	var lines []string
	var cur []rune
	for _, word := range strings.Fields(s) {
		wr := []rune(word)
		if len(cur) > 0 && len(cur)+1+len(wr) <= width {
			cur = append(append(cur, ' '), wr...)
			continue
		}
		if len(cur) > 0 {
			lines = append(lines, string(cur))
		}
		for len(wr) > width {
			lines = append(lines, string(wr[:width]))
			wr = wr[width:]
		}
		cur = wr
	}
	if len(cur) > 0 || len(lines) == 0 {
		lines = append(lines, string(cur))
	}
	return lines
}

func writeCSV(w io.Writer, results []Result) error {
	cw := csv.NewWriter(w)
	cw.Write(header)
	for _, r := range results {
		cw.Write(row(r, false))
	}
	cw.Flush()
	return cw.Error()
}
