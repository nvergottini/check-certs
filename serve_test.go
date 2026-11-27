package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReportServer(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	soon := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(20*24*time.Hour))  // inside 30 days, outside 7
	later := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(90*24*time.Hour)) // outside 30 days

	file := filepath.Join(t.TempDir(), "urls.txt")
	write := func(content string) {
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("good.test:" + soon + "\ngood.test:" + later + "\n")

	s := &reportServer{checker: testChecker(ca.pool), file: file, concurrency: 2, logw: io.Discard}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	tests := []struct {
		path       string
		status     int
		contains   []string
		notContain []string
	}{
		{"/", 200, []string{"good.test:" + soon, "good.test:" + later, `class="active" aria-current="page">All certificates`}, nil},
		{"/?days=30", 200, []string{"good.test:" + soon, `class="active" aria-current="page">Expired or expiring within 30 days`}, []string{"good.test:" + later}},
		{"/?days=7", 200, []string{"No certificates found"}, []string{"good.test:" + soon, "good.test:" + later}},
		{"/?days=soon", 400, []string{"days must be"}, nil},
		{"/healthz", 200, []string{"ok"}, nil},
		{"/other", 404, nil, nil},
	}
	for _, tt := range tests {
		status, body := get(tt.path)
		if status != tt.status {
			t.Errorf("GET %s: status %d, want %d", tt.path, status, tt.status)
		}
		for _, want := range tt.contains {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s: body missing %q", tt.path, want)
			}
		}
		for _, bad := range tt.notContain {
			if strings.Contains(body, bad) {
				t.Errorf("GET %s: body should not contain %q", tt.path, bad)
			}
		}
	}

	// The file is re-read on every request.
	write("good.test:" + later + "\n")
	if _, body := get("/"); strings.Contains(body, "good.test:"+soon) {
		t.Error("report did not pick up the edited URL file")
	}

	// A missing file is a server error, not a crash.
	os.Remove(file)
	if status, _ := get("/"); status != 500 {
		t.Errorf("missing file: status %d, want 500", status)
	}
}

func TestRunServeUsageErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "urls.txt")
	os.WriteFile(file, []byte("a.test\n"), 0o644)
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no file", []string{"-serve"}, "needs -file"},
		{"stdin", []string{"-serve", "-file", "-"}, "needs -file"},
		{"missing file", []string{"-serve", "-file", file + ".missing"}, "no such file"},
		{"URL args", []string{"-serve", "-file", file, "a.test"}, "cannot be combined"},
		{"expiring", []string{"-serve", "-file", file, "-expiring", "7"}, "-expiring cannot be used"},
		{"format", []string{"-serve", "-file", file, "-format", "csv"}, "-format cannot be used"},
	}
	for _, tt := range tests {
		var stderr strings.Builder
		code := run(tt.args, strings.NewReader(""), io.Discard, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), tt.wantErr) {
			t.Errorf("%s: exit %d, stderr %q; want 2 and %q", tt.name, code, stderr.String(), tt.wantErr)
		}
	}
}

func TestReportServerCache(t *testing.T) {
	ca := newTestCA(t)
	start := time.Now()
	port := ca.serve(t, "good.test", start.Add(-time.Hour), start.Add(90*24*time.Hour))
	file := filepath.Join(t.TempDir(), "urls.txt")
	os.WriteFile(file, []byte("good.test:"+port+"\n"), 0o644)

	var lookups atomic.Int32
	clock := start
	checker := testChecker(ca.pool)
	checker.Now = func() time.Time { return clock }
	checker.LookupIP = func(context.Context, string) ([]net.IP, error) {
		lookups.Add(1)
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	s := &reportServer{checker: checker, file: file, concurrency: 1, ttl: 10 * time.Minute, logw: io.Discard}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	get := func(path string) string {
		t.Helper()
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	wantChecks := func(step string, n int32) {
		t.Helper()
		if got := lookups.Load(); got != n {
			t.Errorf("%s: %d checks so far, want %d", step, got, n)
		}
	}

	body := get("/")
	wantChecks("first load", 1)
	if !strings.Contains(body, "Refresh now") || !strings.Contains(body, "cached until") {
		t.Errorf("page missing refresh button or cache note")
	}

	get("/?days=30")
	clock = start.Add(9 * time.Minute)
	get("/")
	wantChecks("views within the TTL", 1)

	clock = start.Add(11 * time.Minute)
	get("/")
	wantChecks("after the TTL", 2)

	// "Refresh now" checks again at once and redirects back to the same view.
	clock = start.Add(12 * time.Minute)
	resp, err := client.PostForm(ts.URL+"/refresh", url.Values{"days": {"7"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "./?days=7" {
		t.Errorf("refresh: status %d, Location %q; want 303 to ./?days=7", resp.StatusCode, resp.Header.Get("Location"))
	}
	wantChecks("forced refresh", 3)
	get("/")
	wantChecks("load after refresh", 3)

	// Changing the URL file makes the cache stale without waiting for the TTL.
	os.WriteFile(file, []byte("good.test:"+port+"\n# comment only\ngood.test:"+port+"\n"), 0o644)
	get("/")
	wantChecks("edited URL file", 5) // two URLs now
	if resp, _ := client.PostForm(ts.URL+"/refresh", url.Values{"days": {"x"}}); resp.StatusCode != 400 {
		t.Errorf("refresh with bad days: status %d, want 400", resp.StatusCode)
	}
}
