package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- shared finding model, grading, and 5-format export engine ----
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Category    string   `json:"category"`
	ATTCK       []string `json:"attck,omitempty"`
	CWE         string   `json:"cwe,omitempty"`
	Description string   `json:"description"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Location    string   `json:"location,omitempty"`
	Score       float64  `json:"score"`
}

type KV struct {
	K string `json:"key"`
	V string `json:"value"`
}

type Report struct {
	Tool      string    `json:"tool"`
	Tagline   string    `json:"tagline"`
	Version   string    `json:"version"`
	Target    string    `json:"target"`
	Generated string    `json:"generated"`
	Findings  []Finding `json:"findings"`
	Stats     []KV      `json:"stats"`
	Notes     []string  `json:"notes,omitempty"`
	Grade     string    `json:"grade"`
	Score     float64   `json:"score"`
}

var sevOrder = map[string]int{"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

func sevRank(s string) int {
	if v, ok := sevOrder[strings.ToUpper(s)]; ok {
		return v
	}
	return 0
}

func sevColor(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return R + B
	case "HIGH":
		return R
	case "MEDIUM":
		return YLW
	case "LOW":
		return GRN
	default:
		return GY
	}
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank(fs[i].Severity) != sevRank(fs[j].Severity) {
			return sevRank(fs[i].Severity) > sevRank(fs[j].Severity)
		}
		return fs[i].Score > fs[j].Score
	})
}

func gradeFromScore(f float64) string {
	switch {
	case f >= 97:
		return "A+"
	case f >= 93:
		return "A"
	case f >= 90:
		return "A-"
	case f >= 87:
		return "B+"
	case f >= 83:
		return "B"
	case f >= 80:
		return "B-"
	case f >= 77:
		return "C+"
	case f >= 73:
		return "C"
	case f >= 70:
		return "C-"
	case f >= 65:
		return "D+"
	case f >= 60:
		return "D"
	default:
		return "F"
	}
}

func computePosture(fs []Finding) (string, float64) {
	score := 100.0
	for _, f := range fs {
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL":
			score -= 22
		case "HIGH":
			score -= 13
		case "MEDIUM":
			score -= 6
		case "LOW":
			score -= 2.5
		case "INFO":
			score -= 0.3
		}
	}
	if score < 0 {
		score = 0
	}
	return gradeFromScore(score), score
}

func sevCounts(fs []Finding) map[string]int {
	m := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
	for _, f := range fs {
		m[strings.ToUpper(f.Severity)]++
	}
	return m
}

func newReport(target string) *Report {
	g, s := "", 0.0
	_ = g
	_ = s
	return &Report{
		Tool:      APPNAME,
		Tagline:   TAGLINE,
		Version:   VERSION,
		Target:    target,
		Generated: time.Now().Format("2006-01-02 15:04:05 -0700"),
	}
}

func (r *Report) finalize() {
	sortFindings(r.Findings)
	r.Grade, r.Score = computePosture(r.Findings)
}

func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func exportJSON(r *Report) string {
	r.finalize()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(r)
	return buf.String()
}

func exportCSV(r *Report) string {
	r.finalize()
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"id", "severity", "score", "category", "title", "attck", "cwe", "location", "description", "remediation"})
	for _, f := range r.Findings {
		w.Write([]string{f.ID, f.Severity, strconv.FormatFloat(f.Score, 'f', 1, 64), f.Category, f.Title, strings.Join(f.ATTCK, " "), f.CWE, f.Location, oneLine(f.Description), oneLine(f.Remediation)})
	}
	w.Flush()
	return buf.String()
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}

func exportTXT(r *Report) string {
	r.finalize()
	var b strings.Builder
	bar := strings.Repeat("=", 72)
	b.WriteString(bar + "\n")
	b.WriteString("  " + r.Tool + " — " + r.Tagline + "\n")
	b.WriteString("  Author: khaled.s.haddad    Site: owlsec.org    Version: " + r.Version + "\n")
	b.WriteString(bar + "\n")
	b.WriteString("Target    : " + r.Target + "\n")
	b.WriteString("Generated : " + r.Generated + "\n")
	b.WriteString(fmt.Sprintf("Posture   : %s (%.1f/100)\n", r.Grade, r.Score))
	c := sevCounts(r.Findings)
	b.WriteString(fmt.Sprintf("Findings  : %d  [CRIT %d | HIGH %d | MED %d | LOW %d | INFO %d]\n",
		len(r.Findings), c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"], c["INFO"]))
	if len(r.Stats) > 0 {
		b.WriteString("\n-- Statistics --\n")
		for _, kv := range r.Stats {
			b.WriteString(fmt.Sprintf("  %-28s : %s\n", kv.K, kv.V))
		}
	}
	if len(r.Findings) > 0 {
		b.WriteString("\n-- Findings --\n")
		for i, f := range r.Findings {
			b.WriteString(fmt.Sprintf("\n[%d] %s  (%s, score %.1f)\n", i+1, f.Title, f.Severity, f.Score))
			b.WriteString("    id         : " + f.ID + "\n")
			b.WriteString("    category   : " + f.Category + "\n")
			if len(f.ATTCK) > 0 {
				b.WriteString("    att&ck     : " + annotateATTCK(f.ATTCK) + "\n")
			}
			if f.CWE != "" {
				b.WriteString("    cwe        : " + f.CWE + "\n")
			}
			if f.Location != "" {
				b.WriteString("    location   : " + f.Location + "\n")
			}
			if f.Description != "" {
				b.WriteString("    detail     : " + f.Description + "\n")
			}
			if f.Evidence != "" {
				b.WriteString("    evidence   : " + oneLine(f.Evidence) + "\n")
			}
			if f.Remediation != "" {
				b.WriteString("    fix        : " + f.Remediation + "\n")
			}
		}
	}
	if len(r.Notes) > 0 {
		b.WriteString("\n-- Notes --\n")
		for _, n := range r.Notes {
			b.WriteString("  * " + n + "\n")
		}
	}
	b.WriteString("\n" + bar + "\n")
	return b.String()
}

func exportMD(r *Report) string {
	r.finalize()
	var b strings.Builder
	b.WriteString("# " + r.Tool + " Report\n\n")
	b.WriteString("*" + r.Tagline + "*\n\n")
	b.WriteString("| Field | Value |\n|---|---|\n")
	b.WriteString("| Target | " + mdEsc(r.Target) + " |\n")
	b.WriteString("| Generated | " + r.Generated + " |\n")
	b.WriteString("| Version | " + r.Version + " |\n")
	b.WriteString(fmt.Sprintf("| Posture | **%s** (%.1f/100) |\n", r.Grade, r.Score))
	c := sevCounts(r.Findings)
	b.WriteString(fmt.Sprintf("| Findings | %d (C%d/H%d/M%d/L%d/I%d) |\n\n",
		len(r.Findings), c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"], c["INFO"]))
	if len(r.Stats) > 0 {
		b.WriteString("## Statistics\n\n| Metric | Value |\n|---|---|\n")
		for _, kv := range r.Stats {
			b.WriteString("| " + mdEsc(kv.K) + " | " + mdEsc(kv.V) + " |\n")
		}
		b.WriteString("\n")
	}
	if len(r.Findings) > 0 {
		b.WriteString("## Findings\n\n")
		for i, f := range r.Findings {
			b.WriteString(fmt.Sprintf("### %d. %s\n\n", i+1, mdEsc(f.Title)))
			b.WriteString("- **Severity:** " + f.Severity + fmt.Sprintf(" (score %.1f)\n", f.Score))
			b.WriteString("- **ID:** `" + f.ID + "`\n")
			b.WriteString("- **Category:** " + mdEsc(f.Category) + "\n")
			if len(f.ATTCK) > 0 {
				b.WriteString("- **ATT&CK:** " + annotateATTCK(f.ATTCK) + "\n")
			}
			if f.CWE != "" {
				b.WriteString("- **CWE:** " + f.CWE + "\n")
			}
			if f.Location != "" {
				b.WriteString("- **Location:** `" + f.Location + "`\n")
			}
			if f.Description != "" {
				b.WriteString("- **Detail:** " + mdEsc(f.Description) + "\n")
			}
			if f.Evidence != "" {
				b.WriteString("- **Evidence:** `" + oneLine(f.Evidence) + "`\n")
			}
			if f.Remediation != "" {
				b.WriteString("- **Fix:** " + mdEsc(f.Remediation) + "\n")
			}
			b.WriteString("\n")
		}
	}
	if len(r.Notes) > 0 {
		b.WriteString("## Notes\n\n")
		for _, n := range r.Notes {
			b.WriteString("- " + mdEsc(n) + "\n")
		}
	}
	return b.String()
}

func mdEsc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

func sarifLevel(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	case "LOW", "INFO":
		return "note"
	default:
		return "none"
	}
}

func exportSARIF(r *Report) string {
	r.finalize()
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription sarifMsg          `json:"shortDescription"`
		FullDescription  sarifMsg          `json:"fullDescription"`
		HelpURI          string            `json:"helpUri,omitempty"`
		Properties       map[string]any    `json:"properties,omitempty"`
		DefaultConfig    map[string]string `json:"defaultConfiguration,omitempty"`
	}
	type sarifArtifact struct {
		URI string `json:"uri"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine,omitempty"`
	}
	type sarifPhys struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
		Region           *sarifRegion  `json:"region,omitempty"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhys `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string         `json:"ruleId"`
		Level     string         `json:"level"`
		Message   sarifMsg       `json:"message"`
		Locations []sarifLoc     `json:"locations,omitempty"`
		Props     map[string]any `json:"properties,omitempty"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifDoc struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	ruleSeen := map[string]bool{}
	var rules []sarifRule
	var results []sarifResult
	for _, f := range r.Findings {
		if !ruleSeen[f.ID] {
			ruleSeen[f.ID] = true
			props := map[string]any{"severity": f.Severity, "category": f.Category}
			if len(f.ATTCK) > 0 {
				props["attck"] = f.ATTCK
			}
			if f.CWE != "" {
				props["cwe"] = f.CWE
			}
			rules = append(rules, sarifRule{
				ID:               f.ID,
				Name:             f.Title,
				ShortDescription: sarifMsg{Text: f.Title},
				FullDescription:  sarifMsg{Text: nonEmpty(f.Description, f.Title)},
				HelpURI:          "https://owlsec.org",
				Properties:       props,
				DefaultConfig:    map[string]string{"level": sarifLevel(f.Severity)},
			})
		}
		loc := nonEmpty(f.Location, r.Target)
		res := sarifResult{
			RuleID:  f.ID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMsg{Text: nonEmpty(f.Description, f.Title)},
			Props:   map[string]any{"score": f.Score, "severity": f.Severity},
			Locations: []sarifLoc{{PhysicalLocation: sarifPhys{
				ArtifactLocation: sarifArtifact{URI: loc},
			}}},
		}
		results = append(results, res)
	}
	doc := sarifDoc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           r.Tool,
				Version:        r.Version,
				InformationURI: "https://owlsec.org",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(doc)
	return buf.String()
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func renderReport(r *Report, format string) string {
	switch strings.ToLower(format) {
	case "json":
		return exportJSON(r)
	case "csv":
		return exportCSV(r)
	case "md", "markdown":
		return exportMD(r)
	case "sarif":
		return exportSARIF(r)
	case "html":
		return exportHTML(r)
	default:
		return exportTXT(r)
	}
}

func emit(r *Report, format, output string) error {
	content := renderReport(r, format)
	if output == "" || output == "-" {
		fmt.Print(content)
		if !strings.HasSuffix(content, "\n") {
			fmt.Println()
		}
		return nil
	}
	if err := os.WriteFile(output, []byte(content), 0644); err != nil {
		return err
	}
	okMsg("wrote " + format + " report to " + output)
	return nil
}

func showFindingsTUI(r *Report) {
	r.finalize()
	if len(r.Findings) == 0 {
		okMsg("no findings")
		return
	}
	rows := [][]string{}
	for _, f := range r.Findings {
		at := strings.Join(f.ATTCK, ",")
		if at == "" {
			at = "-"
		}
		rows = append(rows, []string{f.ID, f.Severity, fmt.Sprintf("%.1f", f.Score), f.Title, at})
	}
	table([]string{"ID", "SEV", "SCORE", "TITLE", "ATT&CK"}, rows)
	fmt.Println()
	info(fmt.Sprintf("posture grade %s (%.1f/100)", r.Grade, r.Score))
}
