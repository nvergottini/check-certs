package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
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

func (s *reportServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleReport)
	mux.HandleFunc("POST /refresh", s.handleRefresh)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	return mux
}

// parseDays reads the "days" view parameter; missing means all (-1).
func parseDays(v string) (int, bool) {
	if v == "" {
		return -1, true
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= 0
}

// viewURL is the page address for a view, relative so it also works when the
// server sits behind a reverse proxy under a sub-path.
func viewURL(days int) string {
	if days < 0 {
		return "./"
	}
	return "./?days=" + strconv.Itoa(days)
}

const badDays = "days must be a non-negative whole number"

// handleRefresh runs a full check, ignoring the cache, then sends the browser
// back to the view it came from.
func (s *reportServer) handleRefresh(w http.ResponseWriter, r *http.Request) {
	days, ok := parseDays(r.FormValue("days"))
	if !ok {
		http.Error(w, badDays, http.StatusBadRequest)
		return
	}
	if _, err := s.current(r.Context(), true); err != nil {
		s.fileError(w, err)
		return
	}
	w.Header().Set("Location", viewURL(days))
	w.WriteHeader(http.StatusSeeOther)
}

func (s *reportServer) fileError(w http.ResponseWriter, err error) {
	fmt.Fprintf(s.logw, "check-certs: %v\n", err)
	http.Error(w, "cannot read URL file: "+err.Error(), http.StatusInternalServerError)
}

func (s *reportServer) handleReport(w http.ResponseWriter, r *http.Request) {
	days, ok := parseDays(r.URL.Query().Get("days"))
	if !ok {
		http.Error(w, badDays, http.StatusBadRequest)
		return
	}
	snap, err := s.current(r.Context(), false)
	if err != nil {
		s.fileError(w, err)
		return
	}

	// Filter against the current time, not the check time, so the 7- and
	// 30-day views stay accurate while results are cached.
	now := s.checker.Now()
	f := filter{expiringWithin: days, excludeErrors: s.excludeErrors}
	var shown []Result
	for _, res := range snap.results {
		if f.keep(res, now) {
			shown = append(shown, res)
		}
	}

	web := &webControls{Days: days, Nav: make([]navLink, len(views))}
	for i, v := range views {
		web.Nav[i] = navLink{Label: v.label, URL: viewURL(v.days), Active: v.days == days}
	}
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
	fmt.Fprintf(s.logw, "check-certs: serving reports for %s on %s\n", s.file, addr)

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
