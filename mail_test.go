package main

import (
	"bufio"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// fakeSMTP accepts one message on a local port and returns the envelope and
// data it received. It speaks just enough SMTP for net/smtp.
type fakeSMTP struct {
	addr string
	got  chan smtpMessage
}

type smtpMessage struct {
	from string
	to   []string
	data string
}

func newFakeSMTP(t *testing.T, rejectRcpt string) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSMTP{addr: ln.Addr().String(), got: make(chan smtpMessage, 1)}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		reply := func(s string) { io.WriteString(conn, s+"\r\n") }
		var m smtpMessage
		reply("220 fake ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimRight(line, "\r\n")
			switch up := strings.ToUpper(cmd); {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				reply("250-fake\r\n250-STARTTLS\r\n250 8BITMIME") // STARTTLS offered but must not be used on loopback
			case strings.HasPrefix(up, "MAIL FROM:"):
				m.from = addrArg(cmd[len("MAIL FROM:"):])
				reply("250 ok")
			case strings.HasPrefix(up, "RCPT TO:"):
				rcpt := addrArg(cmd[len("RCPT TO:"):])
				if rcpt == rejectRcpt {
					reply("550 no such user")
					continue
				}
				m.to = append(m.to, rcpt)
				reply("250 ok")
			case up == "DATA":
				reply("354 go ahead")
				var data strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					data.WriteString(strings.TrimPrefix(l, "."))
				}
				m.data = data.String()
				reply("250 queued")
			case up == "QUIT":
				reply("221 bye")
				f.got <- m
				return
			case strings.HasPrefix(up, "STARTTLS"):
				reply("454 TLS not available in this test")
			default:
				reply("502 unknown")
			}
		}
	}()
	return f
}

// addrArg extracts the address from "<a@b> PARAM=..." in MAIL and RCPT.
func addrArg(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, ">"); strings.HasPrefix(s, "<") && i > 0 {
		return s[1:i]
	}
	return strings.Fields(s)[0]
}

func TestParseMailOptions(t *testing.T) {
	tests := []struct {
		to, from, server, subject string
		wantNil                   bool
		wantErr                   string
	}{
		{wantNil: true, server: "127.0.0.1:25"},
		{to: "a@example.com, Ops Team <ops@example.com>", from: "certs@example.com", server: "127.0.0.1:25"},
		{to: "a@example.com", server: "127.0.0.1:25", wantErr: "needs -mail-from"},
		{from: "certs@example.com", server: "127.0.0.1:25", wantErr: "need -mail-to"},
		{to: "not an address", from: "certs@example.com", server: "127.0.0.1:25", wantErr: "-mail-to"},
		{to: "a@example.com", from: "bad", server: "127.0.0.1:25", wantErr: "-mail-from"},
		{to: "a@example.com", from: "certs@example.com", server: "mail.example.com", wantErr: "host:port"},
	}
	for _, tt := range tests {
		o, err := parseMailOptions(tt.to, tt.from, tt.server, tt.subject)
		switch {
		case tt.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("%+v: err = %v, want %q", tt, err, tt.wantErr)
			}
		case tt.wantNil:
			if o != nil || err != nil {
				t.Errorf("%+v: got %+v, %v; want nil, nil", tt, o, err)
			}
		case err != nil || o == nil:
			t.Errorf("%+v: unexpected error %v", tt, err)
		}
	}
}

func TestDefaultSubject(t *testing.T) {
	rs := []Result{{}, {Issues: []Issue{{Kind: IssueExpired}}}, {}}
	tests := []struct {
		results  []Result
		expiring int
		want     string
	}{
		{rs, -1, "Certificate report: 3 URLs, 1 with errors"},
		{rs[:1], -1, "Certificate report: 1 URL, 0 with errors"},
		{rs, 30, "Certificate report (expired or expiring within 30 days): 3 URLs, 1 with errors"},
		{rs, 1, "Certificate report (expired or expiring within 1 day): 3 URLs, 1 with errors"},
		{rs, 0, "Certificate report (expired): 3 URLs, 1 with errors"},
	}
	for _, tt := range tests {
		if got := defaultSubject(tt.results, tt.expiring); got != tt.want {
			t.Errorf("expiring %d: got %q, want %q", tt.expiring, got, tt.want)
		}
	}
}

func TestRunMailReport(t *testing.T) {
	srv := newFakeSMTP(t, "")
	var stdout, stderr strings.Builder
	code := run([]string{
		"-mail-to", "a@example.com, Ops Team <ops@example.com>",
		"-mail-from", "Cert Checker <certs@example.com>",
		"-mail-server", srv.addr,
		"bad.test:0", // fails without network access; still a row in the report
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit %d, want 1 (report has an error); stderr: %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("report printed to stdout as well as mailed:\n%s", stdout.String())
	}

	var m smtpMessage
	select {
	case m = <-srv.got:
	case <-time.After(5 * time.Second):
		t.Fatal("no message received")
	}
	if m.from != "certs@example.com" || strings.Join(m.to, ",") != "a@example.com,ops@example.com" {
		t.Errorf("envelope from %q to %v", m.from, m.to)
	}

	msg, err := mail.ReadMessage(strings.NewReader(m.data))
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.Header.Get("Subject"); got != "Certificate report: 1 URL, 1 with errors" {
		t.Errorf("Subject = %q", got)
	}
	if got := msg.Header.Get("From"); !strings.Contains(got, "certs@example.com") {
		t.Errorf("From = %q", got)
	}
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("Content-Type = %q, %v", msg.Header.Get("Content-Type"), err)
	}
	parts := map[string]string{}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for {
		p, err := mr.NextPart() // decodes quoted-printable
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		ct, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		parts[ct] = string(b)
	}
	if !strings.Contains(parts["text/html"], ">bad.test:0</td>") || !strings.Contains(parts["text/html"], "<!DOCTYPE html>") {
		t.Errorf("HTML part missing report:\n%s", parts["text/html"])
	}
	if !strings.Contains(parts["text/plain"], "bad.test:0") || !strings.Contains(parts["text/plain"], "URL ") {
		t.Errorf("text part missing table:\n%s", parts["text/plain"])
	}
}

func TestRunMailErrors(t *testing.T) {
	srv := newFakeSMTP(t, "nobody@example.com")
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"rejected recipient", []string{"-mail-to", "nobody@example.com", "-mail-from", "c@example.com", "-mail-server", srv.addr, "bad.test:0"}, "nobody@example.com"},
		{"no server", []string{"-mail-to", "a@example.com", "-mail-from", "c@example.com", "-mail-server", closedPort(t), "bad.test:0"}, "sending mail via"},
		{"with -format", []string{"-mail-to", "a@example.com", "-mail-from", "c@example.com", "-format", "csv", "bad.test:0"}, "-format cannot be used with -mail-to"},
		{"with -serve", []string{"-mail-to", "a@example.com", "-mail-from", "c@example.com", "-serve", "-file", "x"}, "-serve cannot be used with -mail-to"},
	}
	for _, tt := range tests {
		var stderr strings.Builder
		code := run(tt.args, strings.NewReader(""), io.Discard, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), tt.wantErr) {
			t.Errorf("%s: exit %d, stderr %q; want 2 and %q", tt.name, code, stderr.String(), tt.wantErr)
		}
	}
}

func TestRunMailSkipsEmptyReport(t *testing.T) {
	// Nothing listens on the server address, so any attempt to send would
	// fail with exit status 2.
	var stdout, stderr strings.Builder
	code := run([]string{
		"-mail-to", "a@example.com", "-mail-from", "c@example.com", "-mail-server", closedPort(t),
		"-expiring", "30", // bad.test has no certificate, so the filter removes it
		"bad.test:0",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Errorf("exit %d, want 0; stderr: %s", code, stderr.String())
	}
	if got := stdout.String(); !strings.Contains(got, "no email sent") {
		t.Errorf("stdout = %q, want a no-email message", got)
	}
}

func TestWriteEmailHTML(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	results := []Result{
		{Input: "ok.test", IP: "192.0.2.1", Issuer: "<b>CA</b>", NotAfter: now.Add(24 * time.Hour)},
		{Input: "old.test", NotAfter: now.Add(-24 * time.Hour), Issues: []Issue{{Kind: IssueExpired, Message: "expired"}}},
		{Input: "gone.test", Issues: []Issue{{Kind: IssueDNS, Message: "no such host"}}},
		{Input: "pin.test", IP: "192.0.2.3", IPGiven: true, NotAfter: now.Add(24 * time.Hour)},
	}
	var b strings.Builder
	if err := writeEmailHTML(&b, results, now); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"<style", "rem;", "@media", "class=", "<b>CA</b>"} {
		if strings.Contains(out, bad) {
			t.Errorf("email HTML contains %q", bad)
		}
	}
	for _, want := range []string{
		`bgcolor="#ffebe9"`, // expired row
		`bgcolor="#fff8c5"`, // error row
		`&lt;b&gt;CA&lt;/b&gt;`,
		"192.0.2.3*",
		overrideNote[2:],
		"4 URL(s)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("email HTML missing %q", want)
		}
	}

	b.Reset()
	writeEmailHTML(&b, nil, now)
	if !strings.Contains(b.String(), "No certificates found") {
		t.Error("empty email report missing placeholder")
	}
}

func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}
