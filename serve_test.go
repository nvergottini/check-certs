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
	"slices"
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

func TestViewState(t *testing.T) {
	tests := []struct {
		query   string
		want    viewState
		wantURL string
		wantErr bool
	}{
		{"", defaultView, "./", false},
		{"days=30", viewState{days: 30, sort: sortURL}, "./?days=30", false},
		{"sort=url&order=asc", defaultView, "./", false},
		{"sort=end", viewState{days: -1, sort: sortEnd}, "./?sort=end", false},
		{"days=7&sort=end&order=desc", viewState{days: 7, sort: sortEnd, desc: true}, "./?days=7&order=desc&sort=end", false},
		{"order=desc", viewState{days: -1, sort: sortURL, desc: true}, "./?order=desc", false},
		{"days=-1", viewState{}, "", true},
		{"sort=issuer", viewState{}, "", true},
		{"order=up", viewState{}, "", true},
	}
	for _, tt := range tests {
		q, _ := url.ParseQuery(tt.query)
		got, err := parseView(q)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseView(%q): want error", tt.query)
			}
			continue
		}
		if err != nil || got != tt.want || got.url() != tt.wantURL {
			t.Errorf("parseView(%q) = %+v (url %q), %v; want %+v (url %q)", tt.query, got, got.url(), err, tt.want, tt.wantURL)
		}
	}
}

func TestSortResults(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2027, 1, n, 0, 0, 0, 0, time.UTC) }
	base := []Result{
		{Input: "https://b.test/x", Host: "b.test", NotAfter: day(1)},
		{Input: "nocert.test", Host: "nocert.test"},
		{Input: "A.test", Host: "A.test", NotAfter: day(3)},
		{Input: "c.test:8443", Host: "c.test", NotAfter: day(1)},
		{Input: "c.test", Host: "c.test", NotAfter: day(2)},
		{Input: "000 bad url"}, // no Host: sorts by Input
	}
	tests := []struct {
		v    viewState
		want []string
	}{
		{viewState{sort: sortURL}, []string{"000 bad url", "A.test", "https://b.test/x", "c.test", "c.test:8443", "nocert.test"}},
		{viewState{sort: sortURL, desc: true}, []string{"nocert.test", "c.test:8443", "c.test", "https://b.test/x", "A.test", "000 bad url"}},
		// No certificate sorts last either way; equal dates fall back to URL.
		{viewState{sort: sortEnd}, []string{"https://b.test/x", "c.test:8443", "c.test", "A.test", "000 bad url", "nocert.test"}},
		{viewState{sort: sortEnd, desc: true}, []string{"A.test", "c.test", "https://b.test/x", "c.test:8443", "000 bad url", "nocert.test"}},
	}
	for _, tt := range tests {
		rs := slices.Clone(base)
		sortResults(rs, tt.v)
		var got []string
		for _, r := range rs {
			got = append(got, r.Input)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%+v: got %v, want %v", tt.v, got, tt.want)
		}
	}
}

func TestReportServerSorting(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	early := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(5*24*time.Hour))
	late := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	file := filepath.Join(t.TempDir(), "urls.txt")
	// File order: late first. URL order: "good.test:<port>" compares by port.
	os.WriteFile(file, []byte("good.test:"+late+"\ngood.test:"+early+"\n"), 0o644)

	s := &reportServer{checker: testChecker(ca.pool), file: file, concurrency: 2, ttl: time.Hour, logw: io.Discard}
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
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: status %d: %s", path, resp.StatusCode, b)
		}
		return string(b)
	}
	order := func(body string) []string {
		got := []string{early, late}
		slices.SortFunc(got, func(a, b string) int {
			return strings.Index(body, "<td>good.test:"+a+"</td>") - strings.Index(body, "<td>good.test:"+b+"</td>")
		})
		return got
	}
	byURL := []string{early, late}
	if strings.Compare("good.test:"+late, "good.test:"+early) < 0 {
		byURL = []string{late, early}
	}
	reversed := []string{byURL[1], byURL[0]}

	body := get("/")
	if got := order(body); !slices.Equal(got, byURL) {
		t.Errorf("default order = %v, want by URL %v", got, byURL)
	}
	for _, want := range []string{
		`<th aria-sort="ascending"><a class="sort" href="./?order=desc">URL`,
		`<th><a class="sort" href="./?sort=end">END DATE`,
		"<th>ISSUER</th>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("default page missing %q", want)
		}
	}

	if got := order(get("/?order=desc")); !slices.Equal(got, reversed) {
		t.Errorf("URL descending = %v, want %v", got, reversed)
	}
	if got := order(get("/?sort=end")); !slices.Equal(got, []string{early, late}) {
		t.Errorf("end date ascending = %v, want early first", got)
	}

	// Switching views and refreshing keep the sort.
	body = get("/?sort=end&order=desc")
	if got := order(body); !slices.Equal(got, []string{late, early}) {
		t.Errorf("end date descending = %v, want late first", got)
	}
	for _, want := range []string{
		`href="./?days=30&amp;order=desc&amp;sort=end"`,
		`<input type="hidden" name="order" value="desc"><input type="hidden" name="sort" value="end">`,
		`<th aria-sort="descending"><a class="sort" href="./?sort=end">END DATE`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("sorted page missing %q", want)
		}
	}
	resp, err := client.PostForm(ts.URL+"/refresh", url.Values{"sort": {"end"}, "order": {"desc"}, "days": {"30"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "./?days=30&order=desc&sort=end" {
		t.Errorf("refresh Location = %q", loc)
	}

	if resp, _ := client.Get(ts.URL + "/?sort=issuer"); resp.StatusCode != 400 {
		t.Errorf("bad sort column: status %d, want 400", resp.StatusCode)
	}
}

func TestCleanBasePath(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{"", "", false},
		{"/", "", false},
		{"/certs", "/certs", false},
		{"/certs/", "/certs", false},
		{"/tools/check-certs_v2", "/tools/check-certs_v2", false},
		{"certs", "", true},
		{"/a//b", "", true},
		{"/a/../b", "", true},
		{"/{x}", "", true},
		{"/with space", "", true},
	}
	for _, tt := range tests {
		got, err := cleanBasePath(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("cleanBasePath(%q) = %q, %v; want %q, error %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestReportServerBasePath(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	port := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	file := filepath.Join(t.TempDir(), "urls.txt")
	os.WriteFile(file, []byte("good.test:"+port+"\n"), 0o644)

	s := &reportServer{checker: testChecker(ca.pool), file: file, concurrency: 1, ttl: time.Hour, basePath: "/tools/certs", logw: io.Discard}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	tests := []struct {
		method, path string
		status       int
		location     string
	}{
		{"GET", "/tools/certs/", 200, ""},
		{"GET", "/tools/certs/?days=30&sort=end", 200, ""},
		{"GET", "/tools/certs", 301, "/tools/certs/"},
		{"GET", "/tools/certs?days=7", 301, "/tools/certs/?days=7"},
		{"GET", "/tools/certs/healthz", 200, ""},
		{"GET", "/tools/certs/report.csv?days=30", 200, ""},
		{"GET", "/report.csv", 404, ""},
		{"GET", "/healthz", 200, ""},
		{"POST", "/tools/certs/refresh", 303, "./"},
		{"GET", "/", 404, ""},
		{"POST", "/refresh", 404, ""},
		{"GET", "/tools/certsx/", 404, ""},
	}
	for _, tt := range tests {
		req, _ := http.NewRequest(tt.method, ts.URL+tt.path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tt.status || resp.Header.Get("Location") != tt.location {
			t.Errorf("%s %s: status %d, Location %q; want %d, %q", tt.method, tt.path, resp.StatusCode, resp.Header.Get("Location"), tt.status, tt.location)
		}
	}

	// The page's own links stay relative, so they resolve under the base path.
	resp, err := client.Get(ts.URL + "/tools/certs/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`href="./?days=30"`, `action="refresh"`, `href="./?sort=end"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("page missing relative link %q", want)
		}
	}
	if strings.Contains(string(body), `href="/`) {
		t.Error("page contains an absolute link")
	}
}

func TestRunServeBadBasePath(t *testing.T) {
	file := filepath.Join(t.TempDir(), "urls.txt")
	os.WriteFile(file, []byte("a.test\n"), 0o644)
	var stderr strings.Builder
	if code := run([]string{"-serve", "-file", file, "-base-path", "certs"}, strings.NewReader(""), io.Discard, &stderr); code != 2 || !strings.Contains(stderr.String(), "must start with /") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}

func TestReportServerCSV(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	soon := ca.serve(t, "soon.test", now.Add(-time.Hour), now.Add(5*24*time.Hour))
	later := ca.serve(t, "later.test", now.Add(-time.Hour), now.Add(60*24*time.Hour))
	file := filepath.Join(t.TempDir(), "urls.txt")
	os.WriteFile(file, []byte("soon.test:"+soon+"\nlater.test:"+later+"\n"), 0o644)

	s := &reportServer{checker: testChecker(ca.pool), file: file, concurrency: 2, ttl: time.Hour, logw: io.Discard}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()

	get := func(path string) (*http.Response, string) {
		t.Helper()
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}

	resp, body := get("/report.csv?sort=end&order=desc")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="check-certs-`) || !strings.HasSuffix(cd, `.csv"`) {
		t.Errorf("Content-Disposition %q", cd)
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "URL,") || !strings.HasPrefix(lines[1], "later.test:") || !strings.HasPrefix(lines[2], "soon.test:") {
		t.Errorf("sorted CSV:\n%s", body)
	}

	_, body = get("/report.csv?days=7")
	lines = strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "soon.test:") {
		t.Errorf("filtered CSV:\n%s", body)
	}

	if resp, _ := get("/report.csv?days=x"); resp.StatusCode != 400 {
		t.Errorf("bad days: status %d", resp.StatusCode)
	}

	_, page := get("/?days=7&sort=end")
	if !strings.Contains(page, `href="report.csv?days=7&amp;sort=end" download`) {
		t.Errorf("page lacks CSV link for the current view")
	}
}
