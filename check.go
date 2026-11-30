package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const defaultPort = "443"

// IssueKind classifies a problem found while checking a URL.
type IssueKind int

const (
	IssueInvalidURL IssueKind = iota
	IssueDNS
	IssueUnreachable
	IssueHandshake
	IssueExpired
	IssueNotYetValid
	IssueSANMismatch
	IssueUntrusted
	// IssueWeakTLS means the connection used TLS 1.0/1.1 or a cipher suite Go
	// classes as insecure, which only happens with -legacy-tls. The
	// certificate was still checked normally, so this is a note about the
	// server rather than a failure to check it.
	IssueWeakTLS
)

// Issue is one problem found while checking a URL.
type Issue struct {
	Kind    IssueKind
	Message string
}

// Result holds everything learned about one URL.
type Result struct {
	Input    string // the URL as given on the command line, minus any ",IP" override
	Host     string
	Port     string
	IP       string    // address actually connected to (or attempted)
	IPGiven  bool      // IP came from a ",IP" override rather than DNS
	Issuer   string    // empty if no certificate was retrieved
	NotAfter time.Time // zero if no certificate was retrieved
	Issues   []Issue
}

// HasCert reports whether a certificate was retrieved from the server.
func (r Result) HasCert() bool { return !r.NotAfter.IsZero() }

// HasIssue reports whether the result contains an issue of the given kind.
func (r Result) HasIssue(kind IssueKind) bool {
	for _, is := range r.Issues {
		if is.Kind == kind {
			return true
		}
	}
	return false
}

// HasNonExpiryIssue reports whether the result has any issue other than an
// expired certificate or a weak-TLS note. -exclude-errors and the HTML row
// tint use it, so a legacy server's expiring certificate is not hidden.
func (r Result) HasNonExpiryIssue() bool {
	for _, is := range r.Issues {
		if is.Kind != IssueExpired && is.Kind != IssueWeakTLS {
			return true
		}
	}
	return false
}

func (r *Result) addIssue(kind IssueKind, format string, args ...any) {
	r.Issues = append(r.Issues, Issue{Kind: kind, Message: fmt.Sprintf(format, args...)})
}

// Checker retrieves and validates certificates. The zero value is not usable;
// use newChecker.
type Checker struct {
	Timeout  time.Duration                                            // per-URL budget for DNS + connect + handshake
	Roots    *x509.CertPool                                           // trust roots; nil means the system pool
	Now      func() time.Time                                         // clock used for expiry checks
	LookupIP func(ctx context.Context, host string) ([]net.IP, error) // DNS resolver

	// LegacyTLS also offers TLS 1.0/1.1 and the cipher suites Go no longer
	// enables by default (RSA key exchange, 3DES, CBC-SHA256), so old
	// servers can be checked. Safe here: the connection is only used to read
	// the certificate.
	LegacyTLS bool
}

// legacyCipherSuites is every cipher suite Go implements, secure ones first.
// TLS 1.3 suites are not configurable and are always offered.
var legacyCipherSuites = func() []uint16 {
	var ids []uint16
	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, cs.ID)
	}
	return ids
}()

// weakTLS describes the negotiated connection if it is below TLS 1.2 or uses
// an insecure cipher suite, e.g. "TLS 1.0, TLS_RSA_WITH_AES_128_CBC_SHA".
func weakTLS(st tls.ConnectionState) (string, bool) {
	weak := st.Version < tls.VersionTLS12
	for _, cs := range tls.InsecureCipherSuites() {
		if cs.ID == st.CipherSuite {
			weak = true
		}
	}
	return tls.VersionName(st.Version) + ", " + tls.CipherSuiteName(st.CipherSuite), weak
}

func newChecker(timeout time.Duration) *Checker {
	return &Checker{
		Timeout: timeout,
		Now:     time.Now,
		LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		},
	}
}

// splitOverride splits an optional ",IP" suffix off raw, e.g.
// "www.example.com,10.10.10.10". The IP is used instead of resolving the
// host; the host is still used for SNI and the SAN check. The IP may be
// IPv6, with or without brackets. ip is nil if there is no override.
func splitOverride(raw string) (target string, ip net.IP, err error) {
	i := strings.LastIndex(raw, ",")
	if i < 0 {
		return raw, nil, nil
	}
	s := strings.TrimSpace(raw[i+1:])
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	ip = net.ParseIP(s)
	if ip == nil {
		return "", nil, fmt.Errorf("%q after the comma is not an IP address", raw[i+1:])
	}
	return raw[:i], ip, nil
}

// parseTarget extracts host and port from a URL or bare host[:port].
// Accepted forms: example.com, example.com:8443, https://example.com:8443/path,
// 192.0.2.1, [2001:db8::1]:443, 2001:db8::1.
func parseTarget(raw string) (host, port string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("empty URL")
	}
	// Bare IPv6 literal without brackets.
	if ip := net.ParseIP(s); ip != nil {
		return s, defaultPort, nil
	}
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", fmt.Errorf("cannot parse URL: %v", err)
	}
	host, port = u.Hostname(), u.Port()
	if host == "" {
		return "", "", errors.New("no host in URL")
	}
	if port == "" {
		port = defaultPort
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	return host, port, nil
}

// Check connects to one URL and reports what it found. It never returns an
// error; all problems are recorded as Issues in the Result.
func (c *Checker) Check(ctx context.Context, raw string) Result {
	res := Result{Input: raw}
	target, override, err := splitOverride(raw)
	if err != nil {
		res.addIssue(IssueInvalidURL, "invalid URL: %v", err)
		return res
	}
	res.Input = target
	res.IPGiven = override != nil
	host, port, err := parseTarget(target)
	if err != nil {
		res.addIssue(IssueInvalidURL, "invalid URL: %v", err)
		return res
	}
	res.Host, res.Port = host, port

	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	var ips []net.IP
	if override != nil {
		ips = []net.IP{override}
	} else if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		ips, err = c.LookupIP(ctx, host)
		if err == nil && len(ips) == 0 {
			err = errors.New("no addresses found")
		}
		if err != nil {
			res.addIssue(IssueDNS, "DNS resolution failed: %s", dnsErrText(err))
			return res
		}
	}

	// Try each address until one accepts a TCP connection.
	var conn net.Conn
	var dialErr error
	dialer := net.Dialer{}
	for _, ip := range ips {
		res.IP = ip.String()
		conn, dialErr = dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			break
		}
	}
	if dialErr != nil {
		res.IP = ips[0].String()
		if len(ips) > 1 {
			res.addIssue(IssueUnreachable, "site not reachable (tried %d addresses): %s", len(ips), netErrText(dialErr))
		} else {
			res.addIssue(IssueUnreachable, "site not reachable: %s", netErrText(dialErr))
		}
		return res
	}
	defer conn.Close()

	// Verification is done by hand below so that each problem can be reported
	// separately instead of failing the handshake on the first one.
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		// Leave out the post-quantum hybrid key share Go sends by default: it
		// makes the ClientHello large enough that some servers and middleboxes
		// reset the connection, and key exchange strength is irrelevant here.
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	}
	if c.LegacyTLS {
		cfg.MinVersion = tls.VersionTLS10
		cfg.CipherSuites = legacyCipherSuites
	}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.addIssue(IssueHandshake, "TLS handshake failed: %s", netErrText(err))
		return res
	}
	state := tlsConn.ConnectionState()
	certs := state.PeerCertificates
	if len(certs) == 0 {
		res.addIssue(IssueHandshake, "TLS handshake failed: server sent no certificate")
		return res
	}
	leaf := certs[0]
	res.Issuer = issuerName(leaf)
	res.NotAfter = leaf.NotAfter

	now := c.Now()
	switch {
	case now.After(leaf.NotAfter):
		days := int(now.Sub(leaf.NotAfter).Hours() / 24)
		res.addIssue(IssueExpired, "certificate expired %d day(s) ago", days)
	case now.Before(leaf.NotBefore):
		res.addIssue(IssueNotYetValid, "certificate not valid until %s", leaf.NotBefore.UTC().Format(time.DateOnly))
	}

	if err := leaf.VerifyHostname(host); err != nil {
		res.addIssue(IssueSANMismatch, "SAN mismatch: %s", sanMismatchText(leaf, host))
	}

	// Check the chain at a moment inside the leaf's validity window so that an
	// expired leaf is reported only as expired, not also as untrusted.
	verifyAt := now
	if now.After(leaf.NotAfter) {
		verifyAt = leaf.NotAfter.Add(-time.Second)
	} else if now.Before(leaf.NotBefore) {
		verifyAt = leaf.NotBefore.Add(time.Second)
	}
	inter := x509.NewCertPool()
	for _, cert := range certs[1:] {
		inter.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         c.Roots,
		Intermediates: inter,
		CurrentTime:   verifyAt,
	})
	if err != nil {
		res.addIssue(IssueUntrusted, "not trusted: %s", strings.TrimPrefix(err.Error(), "x509: "))
	}
	if desc, weak := weakTLS(state); weak {
		res.addIssue(IssueWeakTLS, "weak TLS: %s", desc)
	}
	return res
}

// maxSANNames is how many of a certificate's names a SAN mismatch lists
// before summarizing the rest as "and N more".
const maxSANNames = 3

// sanMismatchText describes which names leaf is valid for, listing at most
// maxSANNames of them, e.g. "certificate is valid for *.google.com,
// google.com, *.gstatic.com and 60 more, not www.example.com".
func sanMismatchText(leaf *x509.Certificate, host string) string {
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 {
		return fmt.Sprintf("certificate has no SAN names, not valid for %s", host)
	}
	list := strings.Join(names[:min(len(names), maxSANNames)], ", ")
	if extra := len(names) - maxSANNames; extra > 0 {
		list += fmt.Sprintf(" and %d more", extra)
	}
	return fmt.Sprintf("certificate is valid for %s, not %s", list, host)
}

func issuerName(cert *x509.Certificate) string {
	if cn := cert.Issuer.CommonName; cn != "" {
		return cn
	}
	if len(cert.Issuer.Organization) > 0 {
		return cert.Issuer.Organization[0]
	}
	return cert.Issuer.String()
}

func dnsErrText(err error) string {
	var de *net.DNSError
	if errors.As(err, &de) {
		if de.IsTimeout {
			return "timed out"
		}
		return de.Err
	}
	return netErrText(err)
}

// netErrText shortens network errors to their most useful part, e.g.
// "connection refused" instead of "dial tcp 192.0.2.1:443: connect: connection refused".
func netErrText(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timed out"
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		msg := oe.Err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 {
			msg = msg[i+2:]
		}
		return msg
	}
	return err.Error()
}
