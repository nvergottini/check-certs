package main

import (
	"html/template"
	"io"
	"time"
)

// The email version of the HTML report. Many mail clients (Outlook for
// Windows, some webmail) drop <style> blocks, ignore rem units and media
// queries, and restyle <body>. So every element here carries its own inline
// style in px, colors are repeated as bgcolor attributes for Outlook, and
// there is no dark-mode or hover styling.
const (
	emailFont   = "font-family:Arial,Helvetica,sans-serif;"
	emailText   = "#1f2328"
	emailMuted  = "#59636e"
	emailBorder = "#d1d9e0"
	emailHeadBG = "#f6f8fa"
)

// emailRowBG gives the background for each htmlRow.Class.
var emailRowBG = map[string]string{
	"":        "#ffffff",
	"expired": "#ffebe9",
	"error":   "#fff8c5",
}

var emailTmpl = template.Must(template.New("email").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Certificate Report</title>
</head>
<body style="margin:0;padding:0;background-color:#ffffff;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#ffffff" style="width:100%;background-color:#ffffff;">
<tr><td style="padding:16px;{{.Font}}color:{{.Text}};">
<h1 style="margin:0 0 4px 0;{{.Font}}font-size:20px;line-height:26px;font-weight:bold;color:{{.Text}};">Certificate Report</h1>
<p style="margin:0 0 12px 0;{{.Font}}font-size:14px;line-height:20px;color:{{.Muted}};">Checked {{.Generated}} · {{len .Rows}} URL(s)</p>
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
<tr>
{{- range .Header}}
<th align="left" valign="top" bgcolor="{{$.HeadBG}}" style="padding:6px 10px;border-bottom:1px solid {{$.Border}};background-color:{{$.HeadBG}};{{$.Font}}font-size:14px;line-height:20px;font-weight:bold;color:{{$.Text}};text-align:left;">{{.}}</th>
{{- end}}
</tr>
{{- range .Rows}}
<tr>
{{- $bg := .BG}}
{{- range $i, $c := .Cells}}
<td align="left" valign="top" bgcolor="{{$bg}}"{{if index $.NoWrap $i}} nowrap{{end}} style="padding:6px 10px;border-bottom:1px solid {{$.Border}};background-color:{{$bg}};{{$.Font}}font-size:14px;line-height:20px;color:{{$.Text}};{{if index $.NoWrap $i}}white-space:nowrap;{{end}}">{{$c}}</td>
{{- end}}
</tr>
{{- else}}
<tr><td colspan="5" align="center" style="padding:24px 10px;border-bottom:1px solid {{.Border}};{{.Font}}font-size:14px;line-height:20px;font-style:italic;color:{{.Muted}};">No certificates found</td></tr>
{{- end}}
</table>
{{- if .AnyIPGiven}}
<p style="margin:12px 0 0 0;{{.Font}}font-size:13px;line-height:18px;color:{{.Muted}};">{{.Note}}</p>
{{- end}}
</td></tr>
</table>
</body>
</html>
`))

type emailRow struct {
	BG    string
	Cells []string
}

// writeEmailHTML writes the report as email-safe HTML (see emailTmpl).
func writeEmailHTML(w io.Writer, results []Result, checked time.Time) error {
	rows := htmlRows(results)
	erows := make([]emailRow, len(rows))
	for i, r := range rows {
		erows[i] = emailRow{BG: emailRowBG[r.Class], Cells: r.Cells}
	}
	return emailTmpl.Execute(w, map[string]any{
		"Generated":  checked.UTC().Format("2006-01-02 15:04 MST"),
		"Header":     header,
		"Rows":       erows,
		"NoWrap":     []bool{false, true, false, true, false}, // IP ADDRESS, END DATE
		"AnyIPGiven": anyIPGiven(results),
		"Note":       overrideNote,
		"Font":       template.CSS(emailFont),
		"Text":       emailText,
		"Muted":      emailMuted,
		"Border":     emailBorder,
		"HeadBG":     emailHeadBG,
	})
}
