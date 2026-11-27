package main

import (
	"html/template"
	"io"
	"time"
)

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Certificate Report</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; color: #1f2328; background: #fff; }
  h1 { font-size: 1.4rem; margin-bottom: 0.25rem; }
  p.meta { color: #59636e; margin-top: 0; }
  p.note { color: #59636e; font-size: 0.9rem; margin-top: 0.75rem; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: 0.4rem 0.75rem; border-bottom: 1px solid #d1d9e0; vertical-align: top; }
  th { background: #f6f8fa; }
  td.nowrap { white-space: nowrap; }
  td.empty { text-align: center; font-style: italic; color: #59636e; padding: 1.5rem; }
  tr.expired td { background: #ffebe9; }
  tr.error td { background: #fff8c5; }
  @media (prefers-color-scheme: dark) {
    body { color: #e6edf3; background: #0d1117; }
    p.meta, p.note, td.empty { color: #9198a1; }
    th { background: #151b23; }
    th, td { border-color: #3d444d; }
    tr.expired td { background: #3c1618; }
    tr.error td { background: #332b00; }
  }
</style>
</head>
<body>
<h1>Certificate Report</h1>
<p class="meta">Generated {{.Generated}} · {{len .Rows}} URL(s)</p>
<table>
<thead><tr>{{range .Header}}<th>{{.}}</th>{{end}}</tr></thead>
<tbody>
{{- range .Rows}}
<tr{{with .Class}} class="{{.}}"{{end}}>
  <td>{{index .Cells 0}}</td>
  <td class="nowrap">{{index .Cells 1}}</td>
  <td>{{index .Cells 2}}</td>
  <td class="nowrap">{{index .Cells 3}}</td>
  <td>{{index .Cells 4}}</td>
</tr>
{{- else}}
<tr><td class="empty" colspan="5">No certificates found</td></tr>
{{- end}}
</tbody>
</table>
{{- if .AnyIPGiven}}
<p class="note">{{.Note}}</p>
{{- end}}
</body>
</html>
`))

type htmlRow struct {
	Class string // "", "expired" or "error"
	Cells []string
}

// writeHTML writes a standalone HTML page. Rows whose only issue is an expired
// certificate are tinted red; rows with any other issue are tinted yellow.
func writeHTML(w io.Writer, results []Result, now time.Time) error {
	rows := make([]htmlRow, len(results))
	for i, r := range results {
		rows[i].Cells = row(r, true)
		switch {
		case r.HasNonExpiryIssue():
			rows[i].Class = "error"
		case r.HasIssue(IssueExpired):
			rows[i].Class = "expired"
		}
	}
	return htmlTmpl.Execute(w, map[string]any{
		"Generated":  now.UTC().Format("2006-01-02 15:04 MST"),
		"Header":     header,
		"Rows":       rows,
		"AnyIPGiven": anyIPGiven(results),
		"Note":       overrideNote,
	})
}
