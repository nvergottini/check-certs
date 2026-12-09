package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// view is one of the report variants offered at the top of the web page.
type view struct {
	days  int // filter.expiringWithin; negative shows everything
	label string
}

var views = []view{
	{-1, "All certificates"},
	{30, "Expired or expiring within 30 days"},
	{7, "Expired or expiring within 7 days"},
}

// reportServer serves the HTML report. Check results are cached for ttl and
// shared by all views; the URL file is re-read on every request, and a change
// to its list of URLs makes the cache stale immediately.
type reportServer struct {
	checker       *Checker
	file          string
	concurrency   int
	excludeErrors bool
	ttl           time.Duration // 0 disables caching
	basePath      string        // "" for the root, else e.g. "/certs" (see cleanBasePath)
	logw          io.Writer

	mu     sync.Mutex // held while checking, so concurrent requests share one check
	cached *snapshot
}

// snapshot is one complete, unfiltered check of the URL file.
type snapshot struct {
	urls    []string
	results []Result
	checked time.Time
}

// current returns check results for the current URL file, from the cache if
// they are fresh. With force it checks again, unless another request finished
// a check after this one arrived (two people pressing "Refresh now" at once).
func (s *reportServer) current(ctx context.Context, force bool) (*snapshot, error) {
	urls, err := readURLFile(s.file, nil)
	if err != nil {
		return nil, err
	}
	arrived := s.checker.Now()

	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.cached; c != nil && slices.Equal(c.urls, urls) {
		if force && !c.checked.Before(arrived) {
			return c, nil
		}
		if !force && s.ttl > 0 && s.checker.Now().Sub(c.checked) < s.ttl {
			return c, nil
		}
	}
	// Not tied to the request: if the browser gives up, the check still
	// finishes and fills the cache for the next request.
	checked := s.checker.Now()
	results := checkAll(context.WithoutCancel(ctx), s.checker, urls, s.concurrency)
	s.cached = &snapshot{urls: urls, results: results, checked: checked}
	return s.cached, nil
}

// cleanBasePath validates -base-path and returns it without a trailing slash:
// "" for the root, else something like "/certs" or "/tools/certs".
func cleanBasePath(p string) (string, error) {
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "", nil
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("-base-path must start with /, got %q", p)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("-base-path %q has an empty, . or .. segment", p)
		}
		for _, r := range seg {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r)
			if !ok {
				return "", fmt.Errorf("-base-path %q may only contain letters, digits, - . _ ~ and /", p)
			}
		}
	}
	return p, nil
}

// routes serves the app under s.basePath. Page links are relative, so they
// need no change; only the routes and the redirect from the path without a
// trailing slash know the base path.
func (s *reportServer) routes() http.Handler {
	b := s.basePath
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+b+"/{$}", s.handleReport)
	mux.HandleFunc("GET "+b+"/report.csv", s.handleCSV)
	mux.HandleFunc("POST "+b+"/refresh", s.handleRefresh)
	health := func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") }
	mux.HandleFunc("GET "+b+"/healthz", health)
	if b != "" {
		// Container health checks that hit the server directly keep working.
		mux.HandleFunc("GET /healthz", health)
		// "/certs" must become "/certs/", or the page's relative links would
		// resolve against "/".
		mux.HandleFunc("GET "+b, func(w http.ResponseWriter, r *http.Request) {
			target := b + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
		})
	}
	return mux
}

// Sortable columns, as used in the "sort" query parameter.
const (
	sortURL = "url"
	sortEnd = "end"
)

// viewState is what the page's query string selects: the expiry filter and
// the sort order. It is carried through the view links, the column headers
// and "Refresh now", so changing one keeps the others.
type viewState struct {
	days int    // expiry filter; negative shows all certificates
	sort string // sortURL or sortEnd
	desc bool
}

var defaultView = viewState{days: -1, sort: sortURL}

// parseView reads a viewState from query or form values. Missing values take
// their defaults: all certificates, sorted by URL, ascending.
func parseView(q url.Values) (viewState, error) {
	v := defaultView
	if d := q.Get("days"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 {
			return v, errors.New("days must be a non-negative whole number")
		}
		v.days = n
	}
	switch q.Get("sort") {
	case "", sortURL:
	case sortEnd:
		v.sort = sortEnd
	default:
		return v, errors.New(`sort must be "url" or "end"`)
	}
	switch q.Get("order") {
	case "", "asc":
	case "desc":
		v.desc = true
	default:
		return v, errors.New(`order must be "asc" or "desc"`)
	}
	return v, nil
}

// values encodes v, leaving out defaults so the common URLs stay short.
func (v viewState) values() url.Values {
	q := url.Values{}
	if v.days >= 0 {
		q.Set("days", strconv.Itoa(v.days))
	}
	if v.sort != sortURL {
		q.Set("sort", v.sort)
	}
	if v.desc {
		q.Set("order", "desc")
	}
	return q
}

// csvURL is the CSV download of v, relative like url.
func (v viewState) csvURL() string {
	if q := v.values().Encode(); q != "" {
		return "report.csv?" + q
	}
	return "report.csv"
}

// url is the page address for v, relative so it also works when the server
// sits behind a reverse proxy under a sub-path.
func (v viewState) url() string {
	if q := v.values().Encode(); q != "" {
		return "./?" + q
	}
	return "./"
}

// sortResults orders results in place. The URL column sorts by host name, so
// "https://www.github.com" sorts with "www..." rather than under "h", then by
// the URL as written. Sorting by end date puts results without a certificate
// last in either direction; ties sort by URL.
func sortResults(results []Result, v viewState) {
	host := func(r Result) string {
		if r.Host != "" {
			return strings.ToLower(r.Host)
		}
		return strings.ToLower(r.Input) // the URL could not be parsed
	}
	byURL := func(a, b Result) int {
		if c := strings.Compare(host(a), host(b)); c != 0 {
			return c
		}
		if c := strings.Compare(strings.ToLower(a.Input), strings.ToLower(b.Input)); c != 0 {
			return c
		}
		return strings.Compare(a.Input, b.Input)
	}
	slices.SortStableFunc(results, func(a, b Result) int {
		if v.sort == sortEnd {
			switch {
			case !a.HasCert() && !b.HasCert():
				return byURL(a, b)
			case !a.HasCert():
				return 1
			case !b.HasCert():
				return -1
			}
			c := a.NotAfter.Compare(b.NotAfter)
			if v.desc {
				c = -c
			}
			if c != 0 {
				return c
			}
			return byURL(a, b)
		}
		c := byURL(a, b)
		if v.desc {
			c = -c
		}
		return c
	})
}

// sortHeader builds the header link for column col: it sorts ascending by
// that column, or flips the order if the page is already sorted by it.
func sortHeader(cur viewState, col string) sortLink {
	next := cur
	next.sort = col
	next.desc = cur.sort == col && !cur.desc
	l := sortLink{URL: next.url()}
	if cur.sort == col {
		l.Dir = "ascending"
		if cur.desc {
			l.Dir = "descending"
		}
	}
	return l
}

// handleRefresh runs a full check, ignoring the cache, then sends the browser
// back to the view it came from.
func (s *reportServer) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	v, err := parseView(r.PostForm)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.current(r.Context(), true); err != nil {
		s.fileError(w, err)
		return
	}
	w.Header().Set("Location", v.url())
	w.WriteHeader(http.StatusSeeOther)
}

func (s *reportServer) fileError(w http.ResponseWriter, err error) {
	fmt.Fprintf(s.logw, "check-certs: %v\n", err)
	http.Error(w, "cannot read URL file: "+err.Error(), http.StatusInternalServerError)
}

// viewResults parses the view from the query string and returns the cached
// (or freshly checked) results it selects, filtered and sorted. On failure
// it has already written the error response and returns ok false.
func (s *reportServer) viewResults(w http.ResponseWriter, r *http.Request) (cur viewState, snap *snapshot, shown []Result, ok bool) {
	cur, err := parseView(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return cur, nil, nil, false
	}
	snap, err = s.current(r.Context(), false)
	if err != nil {
		s.fileError(w, err)
		return cur, nil, nil, false
	}

	// Filter against the current time, not the check time, so the 7- and
	// 30-day views stay accurate while results are cached. shown is a new
	// slice, so sorting it leaves the cached order alone.
	now := s.checker.Now()
	f := filter{expiringWithin: cur.days, excludeErrors: s.excludeErrors}
	for _, res := range snap.results {
		if f.keep(res, now) {
			shown = append(shown, res)
		}
	}
	sortResults(shown, cur)
	return cur, snap, shown, true
}

// handleCSV sends the same rows as the page for the same query string, as a
// CSV attachment named after the check time.
func (s *reportServer) handleCSV(w http.ResponseWriter, r *http.Request) {
	_, snap, shown, ok := s.viewResults(w, r)
	if !ok {
		return
	}
	var buf bytes.Buffer
	if err := writeCSV(&buf, shown); err != nil {
		fmt.Fprintf(s.logw, "check-certs: writing CSV: %v\n", err)
		http.Error(w, "cannot write CSV", http.StatusInternalServerError)
		return
	}
	name := "check-certs-" + snap.checked.UTC().Format("20060102-1504") + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(buf.Bytes())
}

func (s *reportServer) handleReport(w http.ResponseWriter, r *http.Request) {
	cur, snap, shown, ok := s.viewResults(w, r)
	if !ok {
		return
	}

	web := &webControls{Nav: make([]navLink, len(views)), Sort: make([]sortLink, len(header))}
	for i, vw := range views {
		target := cur
		target.days = vw.days
		web.Nav[i] = navLink{Label: vw.label, URL: target.url(), Active: vw.days == cur.days}
	}
	for name, vals := range cur.values() {
		web.Hidden = append(web.Hidden, formField{Name: name, Value: vals[0]})
	}
	slices.SortFunc(web.Hidden, func(a, b formField) int { return strings.Compare(a.Name, b.Name) })
	web.Sort[colURL] = sortHeader(cur, sortURL)
	web.Sort[colEnd] = sortHeader(cur, sortEnd)
	web.CSVURL = cur.csvURL()
	if s.ttl > 0 {
		web.NextCheck = snap.checked.Add(s.ttl).UTC().Format("15:04 MST")
	}

	var buf bytes.Buffer
	if err := writeHTML(&buf, shown, snap.checked, web); err != nil {
		fmt.Fprintf(s.logw, "check-certs: rendering report: %v\n", err)
		http.Error(w, "cannot render report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(buf.Bytes())
}

// serve runs the web server on addr until SIGINT or SIGTERM. Handling SIGTERM
// matters in a container, where the program is PID 1 and would otherwise
// ignore "podman stop" until it is killed.
func serve(addr string, s *reportServer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr:              addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Fprintf(s.logw, "check-certs: serving reports for %s on %s at %s/\n", s.file, addr, s.basePath)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	fmt.Fprintln(s.logw, "check-certs: shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}
