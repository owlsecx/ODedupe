package main

import (
	"fmt"
	"html"
	"strings"
)

// ---------------------------------------------------------------------------
// HTML report
// ---------------------------------------------------------------------------

func htmlFinding(f Finding) string {
	e := html.EscapeString
	var b strings.Builder
	b.WriteString(`<details class="find"><summary>` + htmlChip(strings.ToLower(f.Severity), strings.ToUpper(f.Severity)) + " " + e(f.ID) + " " + e(f.Title))
	if f.Location != "" {
		b.WriteString(" — " + e(f.Location))
	}
	b.WriteString("</summary>")
	if f.Description != "" {
		b.WriteString("<p>" + e(f.Description) + "</p>")
	}
	if f.Evidence != "" {
		b.WriteString("<p><b>Evidence:</b> <code>" + e(f.Evidence) + "</code></p>")
	}
	if f.Remediation != "" {
		b.WriteString("<p><b>Fix:</b> " + e(f.Remediation) + "</p>")
	}
	refs := append([]string{}, f.ATTCK...)
	if f.CWE != "" {
		refs = append(refs, f.CWE)
	}
	if len(refs) > 0 {
		b.WriteString("<p>" + e(strings.Join(refs, " / ")) + "</p>")
	}
	b.WriteString("</details>\n")
	return b.String()
}

func exportHTML(r *Report) string {
	r.finalize()
	count := map[string]int{}
	for _, f := range r.Findings {
		count[strings.ToUpper(f.Severity)]++
	}
	tiles := [][3]string{{"Grade", r.Grade, fmt.Sprintf("score %.1f/100", r.Score)}}
	for _, s := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		tiles = append(tiles, [3]string{s[:1] + strings.ToLower(s[1:]), fmt.Sprint(count[s]), "findings"})
	}
	body := htmlTiles(tiles)
	if len(r.Stats) > 0 {
		var rows [][]string
		for _, kv := range r.Stats {
			rows = append(rows, []string{html.EscapeString(kv.K), html.EscapeString(kv.V)})
		}
		body += "<h2>Statistics</h2>" + htmlTable([]string{"Name", "Value"}, rows, false)
	}
	if len(r.Findings) == 0 {
		body += "<h2>No findings</h2>"
	} else {
		body += "<h2>Findings</h2>" + htmlSearch("Filter by severity, name, text…")
		for _, f := range r.Findings {
			body += htmlFinding(f)
		}
	}
	return htmlPage(APPNAME, VERSION, AUTHOR+" · owlsec.org", TAGLINE, [][2]string{{"Target", r.Target}, {"Generated", r.Generated}}, body, strings.Join(r.Notes, "; "))
}

// ---------------------------------------------------------------------------
// Format of a report: the option, else the ending of the file name
// ---------------------------------------------------------------------------

func chooseFormat(format, output string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		if i := strings.LastIndex(output, "."); i >= 0 {
			f = strings.ToLower(output[i+1:])
		}
		switch f {
		case "htm":
			return "html", nil
		case "md", "json", "csv", "sarif", "html":
			return f, nil
		}
		return "txt", nil
	}
	switch f {
	case "text":
		return "txt", nil
	case "markdown":
		return "md", nil
	case "txt", "md", "json", "csv", "sarif", "html":
		return f, nil
	}
	return "", fmt.Errorf("unknown --format %s (txt, md, json, csv, sarif or html)", format)
}
