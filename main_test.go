package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
	if err := writeTable(&table, []Result{plain, pinned}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(table.String(), "192.0.2.2*") || !strings.Contains(table.String(), overrideNote) {
		t.Errorf("table missing * or footnote:\n%s", table.String())
	}

	table.Reset()
	writeTable(&table, []Result{plain})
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
