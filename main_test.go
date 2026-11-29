package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseInterspersed(t *testing.T) {
	tests := []struct {
		args     []string
		wantPos  []string
		wantDays int
		wantExcl bool
	}{
		{[]string{"a.com", "b.com"}, []string{"a.com", "b.com"}, -1, false},
		{[]string{"-expiring", "30", "a.com"}, []string{"a.com"}, 30, false},
		{[]string{"a.com", "-exclude-errors", "b.com", "-expiring=7"}, []string{"a.com", "b.com"}, 7, true},
		{[]string{"a.com", "--", "-expiring", "b.com"}, []string{"a.com", "-expiring", "b.com"}, -1, false},
	}
	for _, tt := range tests {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		days := fs.Int("expiring", -1, "")
		excl := fs.Bool("exclude-errors", false, "")
		pos, err := parseInterspersed(fs, tt.args)
		if err != nil {
			t.Errorf("%v: %v", tt.args, err)
			continue
		}
		if !slices.Equal(pos, tt.wantPos) || *days != tt.wantDays || *excl != tt.wantExcl {
			t.Errorf("%v: got %v days=%d excl=%v; want %v days=%d excl=%v",
				tt.args, pos, *days, *excl, tt.wantPos, tt.wantDays, tt.wantExcl)
		}
	}
}

func TestReadURLFile(t *testing.T) {
	input := "a.com\n\n  # comment\n  b.com:8443  \r\nc.com,10.0.0.1\n"
	want := []string{"a.com", "b.com:8443", "c.com,10.0.0.1"}

	path := filepath.Join(t.TempDir(), "urls.txt")
	if err := os.WriteFile(path, []byte(input), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readURLFile(path, nil)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("from file: got %v, %v; want %v", got, err, want)
	}

	got, err = readURLFile("-", strings.NewReader(input))
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("from stdin: got %v, %v; want %v", got, err, want)
	}

	if _, err := readURLFile(filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Error("missing file: want error")
	}
}

func TestRunFileUsageErrors(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.txt")
	os.WriteFile(empty, []byte("# nothing\n"), 0o644)
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"file and URLs", []string{"-file", empty, "a.com"}, "cannot be combined"},
		{"URLs then file", []string{"a.com", "-file", empty}, "cannot be combined"},
		{"empty file", []string{"-file", empty}, "no URLs"},
	}
	for _, tt := range tests {
		var stderr strings.Builder
		code := run(tt.args, strings.NewReader(""), io.Discard, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), tt.wantErr) {
			t.Errorf("%s: exit %d, stderr %q; want 2 and %q", tt.name, code, stderr.String(), tt.wantErr)
		}
	}
}

func TestOverrideMarking(t *testing.T) {
	pinned := Result{Input: "b.test", IP: "192.0.2.2", IPGiven: true}
	plain := Result{Input: "a.test", IP: "192.0.2.1"}

	var table strings.Builder
	if err := writeTable(&table, []Result{plain, pinned}, 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(table.String(), "192.0.2.2*") || !strings.Contains(table.String(), overrideNote) {
		t.Errorf("table missing * or footnote:\n%s", table.String())
	}

	table.Reset()
	writeTable(&table, []Result{plain}, 0)
	if strings.Contains(table.String(), overrideNote) {
		t.Errorf("table has footnote without any override:\n%s", table.String())
	}

	var csv strings.Builder
	if err := writeCSV(&csv, []Result{plain, pinned}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(csv.String(), "*") || !strings.Contains(csv.String(), "b.test,192.0.2.2,") {
		t.Errorf("CSV should list the IP without *:\n%s", csv.String())
	}
}

func TestTableDivider(t *testing.T) {
	results := []Result{{Input: "longer-host.test", IP: "192.0.2.1", Issuer: "CA"}}
	var b strings.Builder
	if err := writeTable(&b, results, 0); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(b.String(), "\n")
	want := "----------------  ----------  ------  --------  ------"
	if len(lines) < 3 || strings.TrimRight(lines[1], " ") != want {
		t.Errorf("divider = %q, want %q\n%s", lines[1], want, b.String())
	}
}

func TestWrapText(t *testing.T) {
	tests := []struct {
		in    string
		width int
		want  []string
	}{
		{"", 10, []string{""}},
		{"short", 10, []string{"short"}},
		{"one two three four", 9, []string{"one two", "three", "four"}},
		{"abcdefghijkl xy", 5, []string{"abcde", "fghij", "kl xy"}},
	}
	for _, tt := range tests {
		if got := wrapText(tt.in, tt.width); !slices.Equal(got, tt.want) {
			t.Errorf("wrapText(%q, %d) = %q, want %q", tt.in, tt.width, got, tt.want)
		}
	}
}

func TestTableWrapping(t *testing.T) {
	long := "SAN mismatch: certificate is valid for a.example, b.example, c.example, d.example, not x.test"
	results := []Result{{Input: "x.test", IP: "192.0.2.1", Issuer: "CA", Issues: []Issue{{Kind: IssueSANMismatch, Message: long}}}}
	// Columns before ERRORS: "x.test"/URL 6, IP 10, ISSUER 6, END DATE 8, plus
	// 2 spaces each = 38, so an 80-column terminal leaves 42 for ERRORS.
	tests := []struct {
		name      string
		termWidth int
		wrapped   bool
	}{
		{"not a terminal", 0, false},
		{"wide enough to fit unwrapped", 200, false},
		{"wraps to fit", 80, true},
		{"too narrow to wrap", 60, false}, // would leave 22 < minWrapWidth
	}
	for _, tt := range tests {
		var b strings.Builder
		if err := writeTable(&b, results, tt.termWidth); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
		if got := len(lines) > 3; got != tt.wrapped {
			t.Errorf("%s: wrapped = %v, want %v\n%s", tt.name, got, tt.wrapped, b.String())
			continue
		}
		if tt.wrapped {
			for _, l := range lines {
				if n := utf8.RuneCountInString(strings.TrimRight(l, " ")); n > tt.termWidth {
					t.Errorf("%s: line is %d wide, terminal is %d: %q", tt.name, n, tt.termWidth, l)
				}
			}
			if !strings.HasPrefix(lines[3], strings.Repeat(" ", 38)) {
				t.Errorf("%s: continuation line not aligned under ERRORS: %q", tt.name, lines[3])
			}
		}
	}
}

func TestRunSortedByURL(t *testing.T) {
	// Invalid URLs fail without touching the network but still get rows.
	args := []string{"zz.test:0", "https://aa.test:0/x", "mm.test:0"}
	for _, format := range []string{"table", "csv", "html"} {
		var out strings.Builder
		run(append([]string{"-format", format}, args...), strings.NewReader(""), &out, io.Discard)
		body := out.String()
		a, m, z := strings.Index(body, "https://aa.test:0/x"), strings.Index(body, "mm.test:0"), strings.Index(body, "zz.test:0")
		if a < 0 || m < 0 || z < 0 || !(a < m && m < z) {
			t.Errorf("%s: rows not sorted by URL (positions aa=%d mm=%d zz=%d)\n%s", format, a, m, z, body)
		}
	}
}

func TestRunVersion(t *testing.T) {
	old := version
	defer func() { version = old }()
	version = "v1.2.3"
	var out strings.Builder
	if code := run([]string{"-version"}, strings.NewReader(""), &out, io.Discard); code != 0 || out.String() != "check-certs v1.2.3\n" {
		t.Errorf("exit %d, output %q", code, out.String())
	}
}
