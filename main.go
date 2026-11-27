// Command check-certs checks the TLS certificates of a list of URLs and prints
// a report of issuer, expiry date and any problems found.
package main

import (
	"bufio"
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
)

const usageText = `Usage: check-certs [options] URL...
       check-certs [options] -file FILE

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

Exit status: 0 if no reported URL has an error, 1 if any does, 2 on bad usage.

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
	expiring := fs.Int("expiring", -1, "show only certificates that are expired or expire within `days` days (0 = expired only)")
	excludeErrors := fs.Bool("exclude-errors", false, "hide URLs with errors other than an expired certificate")
	timeout := fs.Duration("timeout", 10*time.Second, "time limit per URL for DNS, connect and handshake")
	concurrency := fs.Int("concurrency", 10, "number of URLs to check at once")
	format := fs.String("format", "table", "output format: table, csv or html")
	file := fs.String("file", "", "read URLs from `path`, one per line (\"-\" for standard input)")
	urls, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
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
	if *concurrency < 1 {
		*concurrency = 1
	}

	checker := newChecker(*timeout)
	results := checkAll(context.Background(), checker, urls, *concurrency)

	now := checker.Now()
	f := filter{expiringWithin: *expiring, excludeErrors: *excludeErrors}
	var shown []Result
	for _, r := range results {
		if f.keep(r, now) {
			shown = append(shown, r)
		}
	}

	switch *format {
	case "csv":
		err = writeCSV(stdout, shown)
	case "html":
		err = writeHTML(stdout, shown, now)
	default:
		err = writeTable(stdout, shown)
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

func writeTable(w io.Writer, results []Result) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, r := range results {
		cols := row(r, true)
		for i, c := range cols {
			if c == "" {
				cols[i] = "-"
			}
		}
		fmt.Fprintln(tw, strings.Join(cols, "\t"))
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

func writeCSV(w io.Writer, results []Result) error {
	cw := csv.NewWriter(w)
	cw.Write(header)
	for _, r := range results {
		cw.Write(row(r, false))
	}
	cw.Flush()
	return cw.Error()
}
