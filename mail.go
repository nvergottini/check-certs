package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"time"
)

// mailOptions are the -mail-* settings.
type mailOptions struct {
	server  string // host:port
	from    *mail.Address
	to      []*mail.Address
	subject string // empty for the default subject
}

// parseMailOptions validates the -mail-* flags. It returns nil options when
// no recipients were given, meaning the report is not emailed.
func parseMailOptions(to, from, server, subject string) (*mailOptions, error) {
	if strings.TrimSpace(to) == "" {
		if from != "" || subject != "" {
			return nil, errors.New("-mail-from and -mail-subject need -mail-to")
		}
		return nil, nil
	}
	rcpts, err := mail.ParseAddressList(to)
	if err != nil {
		return nil, fmt.Errorf("-mail-to: %v", err)
	}
	if from == "" {
		return nil, errors.New("-mail-to needs -mail-from")
	}
	sender, err := mail.ParseAddress(from)
	if err != nil {
		return nil, fmt.Errorf("-mail-from: %v", err)
	}
	if _, port, err := net.SplitHostPort(server); err != nil || port == "" {
		return nil, fmt.Errorf("-mail-server must be host:port, got %q", server)
	}
	return &mailOptions{server: server, from: sender, to: rcpts, subject: subject}, nil
}

// defaultSubject summarizes the report, e.g.
// "Certificate report: 20 URLs, 3 with errors". expiringWithin is the
// -expiring value; when it is in effect the subject says so, e.g.
// "Certificate report (expired or expiring within 30 days): 3 URLs, 1 with errors".
func defaultSubject(results []Result, expiringWithin int) string {
	withIssues := 0
	for _, r := range results {
		if len(r.Issues) > 0 {
			withIssues++
		}
	}
	urls := "URLs"
	if len(results) == 1 {
		urls = "URL"
	}
	scope := ""
	switch {
	case expiringWithin == 0:
		scope = " (expired)"
	case expiringWithin == 1:
		scope = " (expired or expiring within 1 day)"
	case expiringWithin > 1:
		scope = fmt.Sprintf(" (expired or expiring within %d days)", expiringWithin)
	}
	return fmt.Sprintf("Certificate report%s: %d %s, %d with errors", scope, len(results), urls, withIssues)
}

// buildMessage returns an RFC 5322 message with the report as HTML and, for
// mail clients that do not show HTML, as the plain-text table.
func buildMessage(o *mailOptions, subject string, html, text []byte, now time.Time) ([]byte, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, part := range []struct {
		contentType string
		content     []byte
	}{
		{"text/plain; charset=utf-8", text}, // least preferred first
		{"text/html; charset=utf-8", html},
	} {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.contentType},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		qp := quotedprintable.NewWriter(w)
		if _, err := qp.Write(part.content); err != nil {
			return nil, err
		}
		if err := qp.Close(); err != nil {
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}

	to := make([]string, len(o.to))
	for i, a := range o.to {
		to[i] = a.String()
	}
	domain := "check-certs.invalid"
	if at := strings.LastIndex(o.from.Address, "@"); at >= 0 {
		domain = o.from.Address[at+1:]
	}
	id := make([]byte, 12)
	rand.Read(id)

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\n", o.from)
	fmt.Fprintf(&msg, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&msg, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&msg, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&msg, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id), domain)
	fmt.Fprintf(&msg, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&msg, "Content-Type: multipart/alternative; boundary=%q\r\n", mw.Boundary())
	fmt.Fprintf(&msg, "\r\n")
	msg.Write(body.Bytes())
	return msg.Bytes(), nil
}

// sendMail delivers msg through the SMTP server in o. It upgrades to TLS with
// STARTTLS when the server offers it, verifying the server's certificate
// unless the server is on the loopback interface (a local relay such as
// Postfix usually has a self-signed certificate, and the traffic never leaves
// the machine). No authentication is used; the server must accept the mail.
func sendMail(o *mailOptions, msg []byte, timeout time.Duration) error {
	host, _, _ := net.SplitHostPort(o.server)
	conn, err := net.DialTimeout("tcp", o.server, timeout)
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()

	if name, err := os.Hostname(); err == nil && name != "" {
		if err := c.Hello(name); err != nil {
			return err
		}
	}
	if ok, _ := c.Extension("STARTTLS"); ok && !isLoopback(host) {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return fmt.Errorf("STARTTLS: %v", err)
		}
	}
	if err := c.Mail(o.from.Address); err != nil {
		return err
	}
	for _, a := range o.to {
		if err := c.Rcpt(a.Address); err != nil {
			return fmt.Errorf("recipient %s: %v", a.Address, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
