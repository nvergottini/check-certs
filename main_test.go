package main

import (
	"flag"
	"io"
	"slices"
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
