package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in, host, port string
		wantErr        bool
	}{
		{in: "example.com", host: "example.com", port: "443"},
		{in: "example.com:8443", host: "example.com", port: "8443"},
		{in: "https://example.com", host: "example.com", port: "443"},
		{in: "https://example.com:8443/path?q=1", host: "example.com", port: "8443"},
		{in: "192.0.2.1", host: "192.0.2.1", port: "443"},
		{in: "192.0.2.1:993", host: "192.0.2.1", port: "993"},
		{in: "[2001:db8::1]:8443", host: "2001:db8::1", port: "8443"},
		{in: "2001:db8::1", host: "2001:db8::1", port: "443"},
		{in: "", wantErr: true},
		{in: "example.com:0", wantErr: true},
		{in: "example.com:99999", wantErr: true},
		{in: "example.com:https", wantErr: true},
	}
	for _, tt := range tests {
		host, port, err := parseTarget(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseTarget(%q): want error, got %q %q", tt.in, host, port)
			}
			continue
		}
		if err != nil || host != tt.host || port != tt.port {
			t.Errorf("parseTarget(%q) = %q, %q, %v; want %q, %q", tt.in, host, port, err, tt.host, tt.port)
		}
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-10 * 365 * 24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// serve starts a TLS server presenting a leaf for dnsName valid in
// [notBefore, notAfter] and returns its port.
func (ca *testCA) serve(t *testing.T, dnsName string, notBefore, notAfter time.Time) string {
	t.Helper()
	return ca.serveWith(t, dnsName, notBefore, notAfter, nil)
}

// serveWith is serve with control over the server's TLS settings. If
// legacy is not nil, the leaf gets an RSA key (needed for RSA key exchange)
// and legacy adjusts the server config, e.g. to allow only old ciphers.
func (ca *testCA) serveWith(t *testing.T, dnsName string, notBefore, notAfter time.Time, legacy func(*tls.Config)) string {
	t.Helper()
	var key crypto.Signer
	var err error
	usage := x509.KeyUsageDigitalSignature
	if legacy != nil {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		usage |= x509.KeyUsageKeyEncipherment
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     usage,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	if legacy != nil {
		legacy(cfg)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func testChecker(roots *x509.CertPool) *Checker {
	return &Checker{
		Timeout: 5 * time.Second,
		Roots:   roots,
		Now:     time.Now,
		LookupIP: func(_ context.Context, host string) ([]net.IP, error) {
			if host == "missing.test" {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	}
}

func issueKinds(r Result) []IssueKind {
	var kinds []IssueKind
	for _, is := range r.Issues {
		kinds = append(kinds, is.Kind)
	}
	return kinds
}

func TestCheck(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	valid := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	expired := ca.serve(t, "good.test", now.Add(-60*24*time.Hour), now.Add(-24*time.Hour))
	otherName := ca.serve(t, "other.test", now.Add(-time.Hour), now.Add(30*24*time.Hour))

	// A port with nothing listening on it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPort, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()

	tests := []struct {
		name  string
		url   string
		roots *x509.CertPool
		want  []IssueKind
	}{
		{"valid", "https://good.test:" + valid, ca.pool, nil},
		{"expired", "good.test:" + expired, ca.pool, []IssueKind{IssueExpired}},
		{"SAN mismatch", "good.test:" + otherName, ca.pool, []IssueKind{IssueSANMismatch}},
		{"untrusted", "good.test:" + valid, x509.NewCertPool(), []IssueKind{IssueUntrusted}},
		{"DNS failure", "missing.test", ca.pool, []IssueKind{IssueDNS}},
		{"unreachable", "good.test:" + closedPort, ca.pool, []IssueKind{IssueUnreachable}},
		{"invalid URL", "good.test:notaport", ca.pool, []IssueKind{IssueInvalidURL}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := testChecker(tt.roots).Check(context.Background(), tt.url)
			got := issueKinds(r)
			if len(got) != len(tt.want) {
				t.Fatalf("issues = %+v; want kinds %v", r.Issues, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("issues = %+v; want kinds %v", r.Issues, tt.want)
				}
			}
			if tt.name == "valid" {
				if r.Issuer != "Test CA" || r.IP != "127.0.0.1" || !r.HasCert() {
					t.Errorf("valid result = %+v", r)
				}
			}
		})
	}
}

func TestFilter(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	expired := Result{Input: "expired", NotAfter: now.Add(-24 * time.Hour), Issues: []Issue{{Kind: IssueExpired}}}
	soon := Result{Input: "soon", NotAfter: now.Add(5 * 24 * time.Hour)}
	later := Result{Input: "later", NotAfter: now.Add(90 * 24 * time.Hour)}
	dnsFail := Result{Input: "dns", Issues: []Issue{{Kind: IssueDNS}}}
	untrustedSoon := Result{Input: "untrusted", NotAfter: now.Add(5 * 24 * time.Hour), Issues: []Issue{{Kind: IssueUntrusted}}}
	all := []Result{expired, soon, later, dnsFail, untrustedSoon}

	tests := []struct {
		name string
		f    filter
		want []string
	}{
		{"none", filter{expiringWithin: -1}, []string{"expired", "soon", "later", "dns", "untrusted"}},
		{"expired only", filter{expiringWithin: 0}, []string{"expired"}},
		{"within 30 days", filter{expiringWithin: 30}, []string{"expired", "soon", "untrusted"}},
		{"exclude errors", filter{expiringWithin: -1, excludeErrors: true}, []string{"expired", "soon", "later"}},
		{"both", filter{expiringWithin: 30, excludeErrors: true}, []string{"expired", "soon"}},
	}
	for _, tt := range tests {
		var got []string
		for _, r := range all {
			if tt.f.keep(r, now) {
				got = append(got, r.Input)
			}
		}
		if len(got) != len(tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
				break
			}
		}
	}
}

func TestSplitOverride(t *testing.T) {
	tests := []struct {
		in, target, ip string
		wantErr        bool
	}{
		{in: "www.example.com", target: "www.example.com"},
		{in: "www.example.com,10.10.10.10", target: "www.example.com", ip: "10.10.10.10"},
		{in: "https://www.example.com:8443/x,10.10.10.10", target: "https://www.example.com:8443/x", ip: "10.10.10.10"},
		{in: "www.example.com,2001:db8::1", target: "www.example.com", ip: "2001:db8::1"},
		{in: "www.example.com,[2001:db8::1]", target: "www.example.com", ip: "2001:db8::1"},
		{in: "www.example.com, 10.10.10.10", target: "www.example.com", ip: "10.10.10.10"},
		{in: "www.example.com,", wantErr: true},
		{in: "www.example.com,not-an-ip", wantErr: true},
	}
	for _, tt := range tests {
		target, ip, err := splitOverride(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("splitOverride(%q): want error", tt.in)
			}
			continue
		}
		gotIP := ""
		if ip != nil {
			gotIP = ip.String()
		}
		if err != nil || target != tt.target || gotIP != tt.ip {
			t.Errorf("splitOverride(%q) = %q, %q, %v; want %q, %q", tt.in, target, gotIP, err, tt.target, tt.ip)
		}
	}
}

func TestCheckIPOverride(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	port := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(30*24*time.Hour))

	c := testChecker(ca.pool)
	c.LookupIP = func(context.Context, string) ([]net.IP, error) {
		t.Error("LookupIP called despite IP override")
		return nil, &net.DNSError{Err: "no such host"}
	}
	r := c.Check(context.Background(), "good.test:"+port+",127.0.0.1")
	if len(r.Issues) != 0 || r.IP != "127.0.0.1" || !r.IPGiven || r.Input != "good.test:"+port || r.Issuer != "Test CA" {
		t.Errorf("result = %+v", r)
	}

	// The URL's host, not the override IP, is what the SAN check uses.
	r = c.Check(context.Background(), "wrong.test:"+port+",127.0.0.1")
	if !r.HasIssue(IssueSANMismatch) {
		t.Errorf("want SAN mismatch, got %+v", r.Issues)
	}

	r = c.Check(context.Background(), "good.test,bogus")
	if !r.HasIssue(IssueInvalidURL) {
		t.Errorf("want invalid URL, got %+v", r.Issues)
	}
}

func TestSANMismatchText(t *testing.T) {
	tests := []struct {
		dns  []string
		ips  []net.IP
		want string
	}{
		{nil, nil, "certificate has no SAN names, not valid for x.test"},
		{[]string{"a.test"}, nil, "certificate is valid for a.test, not x.test"},
		{[]string{"a.test", "b.test"}, []net.IP{net.ParseIP("192.0.2.1")}, "certificate is valid for a.test, b.test, 192.0.2.1, not x.test"},
		{[]string{"a.test", "b.test", "c.test", "d.test", "e.test"}, nil, "certificate is valid for a.test, b.test, c.test and 2 more, not x.test"},
	}
	for _, tt := range tests {
		leaf := &x509.Certificate{DNSNames: tt.dns, IPAddresses: tt.ips}
		if got := sanMismatchText(leaf, "x.test"); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

func TestLegacyTLS(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	valid := func(legacy func(*tls.Config)) string {
		return ca.serveWith(t, "good.test", now.Add(-time.Hour), now.Add(30*24*time.Hour), legacy)
	}
	rsaOnly := valid(func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}
	})
	tls10 := valid(func(c *tls.Config) {
		c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
	})
	modern := ca.serve(t, "good.test", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	expiredRSA := ca.serveWith(t, "good.test", now.Add(-60*24*time.Hour), now.Add(-24*time.Hour), func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}
	})

	tests := []struct {
		name    string
		port    string
		legacy  bool
		want    []IssueKind
		wantMsg string
	}{
		{"RSA kex without -legacy-tls", rsaOnly, false, []IssueKind{IssueHandshake}, ""},
		{"RSA kex with -legacy-tls", rsaOnly, true, []IssueKind{IssueWeakTLS}, "weak TLS: TLS 1.2, TLS_RSA_WITH_AES_128_GCM_SHA256"},
		{"TLS 1.0 without -legacy-tls", tls10, false, []IssueKind{IssueHandshake}, ""},
		{"TLS 1.0 with -legacy-tls", tls10, true, []IssueKind{IssueWeakTLS}, "weak TLS: TLS 1.0, "},
		{"modern server with -legacy-tls", modern, true, nil, ""},
		{"expired on legacy server", expiredRSA, true, []IssueKind{IssueExpired, IssueWeakTLS}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testChecker(ca.pool)
			c.LegacyTLS = tt.legacy
			r := c.Check(context.Background(), "good.test:"+tt.port)
			if got := issueKinds(r); !slices.Equal(got, tt.want) {
				t.Fatalf("issues = %+v; want kinds %v", r.Issues, tt.want)
			}
			if tt.wantMsg != "" && !strings.HasPrefix(r.Issues[len(r.Issues)-1].Message, tt.wantMsg) {
				t.Errorf("message = %q, want prefix %q", r.Issues[len(r.Issues)-1].Message, tt.wantMsg)
			}
			if tt.legacy && tt.want != nil && !r.HasCert() {
				t.Error("certificate not read")
			}
		})
	}
}

func TestWeakTLSIsNotExcluded(t *testing.T) {
	now := time.Now()
	weak := Result{Input: "old.test", NotAfter: now.Add(5 * 24 * time.Hour), Issues: []Issue{{Kind: IssueWeakTLS, Message: "weak TLS: TLS 1.0, x"}}}
	f := filter{expiringWithin: 30, excludeErrors: true}
	if !f.keep(weak, now) {
		t.Error("-exclude-errors hid a result whose only issue is weak TLS")
	}
}
