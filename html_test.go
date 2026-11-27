package main

import (
	"strings"
	"testing"
	"time"
)

func TestWriteHTML(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	results := []Result{
		{Input: "ok.test", IP: "192.0.2.1", Issuer: "<script>x</script>", NotAfter: now.Add(24 * time.Hour)},
		{Input: "old.test", IP: "192.0.2.2", NotAfter: now.Add(-24 * time.Hour), Issues: []Issue{{Kind: IssueExpired, Message: "certificate expired 1 day(s) ago"}}},
		{Input: "gone.test", Issues: []Issue{{Kind: IssueDNS, Message: "DNS resolution failed: no such host"}}},
		{Input: "pin.test", IP: "192.0.2.3", IPGiven: true, NotAfter: now.Add(24 * time.Hour)},
	}
	var b strings.Builder
	if err := writeHTML(&b, results, now, nil); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"<!DOCTYPE html>",
		"<th>END DATE</th>",
		"&lt;script&gt;x&lt;/script&gt;",
		`<tr class="expired">`,
		`<tr class="error">`,
		"192.0.2.3*",
		"2026-06-02",
		"4 URL(s)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Error("issuer was not HTML-escaped")
	}
}

func TestWriteHTMLEmpty(t *testing.T) {
	var b strings.Builder
	if err := writeHTML(&b, nil, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, "No certificates found") || !strings.Contains(out, "<th>URL</th>") {
		t.Errorf("empty report missing placeholder row or header:\n%s", out)
	}
}

func TestWriteHTMLOverrideNote(t *testing.T) {
	const note = "IP address given with the URL"
	plain := Result{Input: "a.test", IP: "192.0.2.1"}
	pinned := Result{Input: "b.test", IP: "192.0.2.2", IPGiven: true}
	for _, tt := range []struct {
		results []Result
		want    bool
	}{
		{nil, false},
		{[]Result{plain}, false},
		{[]Result{plain, pinned}, true},
	} {
		var b strings.Builder
		if err := writeHTML(&b, tt.results, time.Now(), nil); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(b.String(), note); got != tt.want {
			t.Errorf("%d result(s): footnote present = %v, want %v", len(tt.results), got, tt.want)
		}
	}
}
