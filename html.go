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
  .toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; margin: 0.75rem 0; }
  nav { display: flex; flex-wrap: wrap; gap: 0.5rem; }
  .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
  a.download { padding: 0.35rem 0.9rem; border: 1px solid #d1d9e0; border-radius: 6px; color: #0969da; text-decoration: none; }
  a.download:hover { background: #f6f8fa; }
  form.refresh { margin: 0; }
  form.refresh button { font: inherit; padding: 0.35rem 0.9rem; border: 1px solid #1f883d; border-radius: 6px; background: #1f883d; color: #fff; cursor: pointer; }
  form.refresh button:hover { background: #1a7f37; }
  form.refresh button:disabled { opacity: 0.6; cursor: progress; }
  nav a { padding: 0.35rem 0.8rem; border: 1px solid #d1d9e0; border-radius: 999px; color: #0969da; text-decoration: none; }
  nav a:hover { background: #f6f8fa; }
  nav a.active { background: #0969da; border-color: #0969da; color: #fff; }
  p.note { color: #59636e; font-size: 0.9rem; margin-top: 0.75rem; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: 0.4rem 0.75rem; border-bottom: 1px solid #d1d9e0; vertical-align: top; }
  th { background: #f6f8fa; }
  td.nowrap { white-space: nowrap; }
  th a.sort { color: inherit; text-decoration: none; white-space: nowrap; }
  th a.sort:hover { text-decoration: underline; }
  th a.sort .arrow { display: inline-block; width: 1em; margin-left: 0.25rem; color: #59636e; }
  th[aria-sort] a.sort .arrow { color: #0969da; }
  td.empty { text-align: center; font-style: italic; color: #59636e; padding: 1.5rem; }
  tr.expired td { background: #ffebe9; }
  tr.error td { background: #fff8c5; }
  @media (prefers-color-scheme: dark) {
    body { color: #e6edf3; background: #0d1117; }
    p.meta, p.note, td.empty { color: #9198a1; }
    th { background: #151b23; }
    nav a { border-color: #3d444d; color: #4493f8; }
    nav a:hover, a.download:hover { background: #151b23; }
    a.download { border-color: #3d444d; color: #4493f8; }
    nav a.active { background: #1f6feb; border-color: #1f6feb; color: #fff; }
    th a.sort .arrow { color: #9198a1; }
    th[aria-sort] a.sort .arrow { color: #4493f8; }
    th, td { border-color: #3d444d; }
    tr.expired td { background: #3c1618; }
    tr.error td { background: #332b00; }
  }
</style>
</head>
<body>
<h1>Certificate Report</h1>
{{- with .Web}}
<div class="toolbar">
<nav>{{range .Nav}}<a href="{{.URL}}"{{if .Active}} class="active" aria-current="page"{{end}}>{{.Label}}</a>{{end}}</nav>
<div class="actions">
<a class="download" href="{{.CSVURL}}" download>Download CSV</a>
<form class="refresh" method="post" action="refresh" onsubmit="var b=this.querySelector('button');b.disabled=true;b.textContent='Checking…'">
{{- range .Hidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end -}}
<button type="submit">Refresh now</button>
</form>
</div>
</div>
{{- end}}
<p class="meta">Checked {{.Generated}} · {{len .Rows}} URL(s){{with .Web}}{{with .NextCheck}} · cached until {{.}}{{end}}{{end}}</p>
<table>
<thead><tr>
{{- range .Header}}
<th{{with .Dir}} aria-sort="{{.}}"{{end}}>{{if .URL}}<a class="sort" href="{{.URL}}">{{.Label}}<span class="arrow" aria-hidden="true">{{.Arrow}}</span></a>{{else}}{{.Label}}{{end}}</th>
{{- end}}
</tr></thead>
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

// webControls are the parts of the page only the web server shows.
type webControls struct {
	Nav       []navLink   // view links at the top of the page
	Hidden    []formField // current view state, kept across "Refresh now"
	Sort      []sortLink  // per column of header; zero value means not sortable
	NextCheck string      // when the cached results expire; empty if caching is off
	CSVURL    string      // the current view as a CSV download
}

type formField struct{ Name, Value string }

// sortLink makes a column header a link that sorts by that column.
type sortLink struct {
	URL string // page address sorted by this column; empty if not sortable
	Dir string // "ascending" or "descending" if the page is sorted by it
}

// headerCell is one rendered <th>.
type headerCell struct {
	Label, URL, Dir, Arrow string
}

// navLink is one entry in the row of view links at the top of the page.
type navLink struct {
	Label  string
	URL    string
	Active bool
}

// htmlRows returns the cells of each result and whether to tint the row:
// "expired" if its only issue is an expired certificate, "error" for any
// other issue.
func htmlRows(results []Result) []htmlRow {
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
	return rows
}

// writeHTML writes a standalone HTML page. Rows whose only issue is an expired
// certificate are tinted red; rows with any other issue are tinted yellow.
// checked is when the certificates were checked. web adds the server's view
// links and refresh button; it is nil for the command-line report.
func writeHTML(w io.Writer, results []Result, checked time.Time, web *webControls) error {
	rows := htmlRows(results)
	cells := make([]headerCell, len(header))
	for i, h := range header {
		cells[i].Label = h
		if web == nil || i >= len(web.Sort) || web.Sort[i].URL == "" {
			continue
		}
		l := web.Sort[i]
		cells[i].URL, cells[i].Dir = l.URL, l.Dir
		switch l.Dir {
		case "ascending":
			cells[i].Arrow = "▲"
		case "descending":
			cells[i].Arrow = "▼"
		default:
			cells[i].Arrow = "↕"
		}
	}
	return htmlTmpl.Execute(w, map[string]any{
		"Generated":  checked.UTC().Format("2006-01-02 15:04 MST"),
		"Header":     cells,
		"Rows":       rows,
		"AnyIPGiven": anyIPGiven(results),
		"Note":       overrideNote,
		"Web":        web,
	})
}
