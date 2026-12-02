package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Report builder (findings + posture grade)
// ---------------------------------------------------------------------------

var sensitiveNames = []string{"id_rsa", "id_ed25519", ".env", "credentials", "secret", "password", ".pem", ".key", ".kdbx", "wallet", ".ovpn", "shadow", "htpasswd"}

func looksSensitive(path string) bool {
	low := strings.ToLower(filepath.Base(path))
	for _, s := range sensitiveNames {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

func buildReport(res *scanResult) *Report {
	r := newReport(res.cfg.root)
	wasteRatio := 0.0
	if res.totalBytes > 0 {
		wasteRatio = float64(res.wasted) / float64(res.totalBytes)
	}
	r.Stats = append(r.Stats,
		KV{"root", res.cfg.root},
		KV{"algorithm", res.cfg.algo},
		KV{"files_scanned", commaInt(int64(res.total))},
		KV{"total_size", humanBytes(res.totalBytes)},
		KV{"size_collision_candidates", commaInt(int64(res.candidates))},
		KV{"duplicate_groups", commaInt(int64(len(res.groups)))},
		KV{"reclaimable", humanBytes(res.wasted)},
		KV{"waste_ratio", fmt.Sprintf("%.2f%%", wasteRatio*100)},
		KV{"scan_time", res.elapsed.Round(time.Millisecond).String()},
	)
	dupFiles := 0
	for _, g := range res.groups {
		dupFiles += len(g.files) - 1
	}
	r.Stats = append(r.Stats, KV{"redundant_files", commaInt(int64(dupFiles))})
	if dd := duplicateDirectories(res); len(dd) > 0 {
		r.Stats = append(r.Stats, KV{"duplicate_directories", strconv.Itoa(len(dd))})
		r.Findings = append(r.Findings, Finding{ID: "DEDUPE-DUP-DIR", Title: "Entire directories are duplicated",
			Severity: "LOW", Category: "storage", Score: 2.5,
			Description: fmt.Sprintf("%d sets of directories contain byte-identical file collections; consider consolidating whole trees.", len(dd))})
	}

	// Posture: waste ratio drives severity.
	switch {
	case wasteRatio > 0.4:
		r.Findings = append(r.Findings, Finding{ID: "DEDUPE-WASTE-CRIT", Title: "Severe storage waste from duplicates",
			Severity: "HIGH", Category: "storage", Score: 7.0,
			Description: fmt.Sprintf("%.1f%% of scanned bytes (%s) are redundant duplicate copies.", wasteRatio*100, humanBytes(res.wasted)),
			Remediation: "Review the action plan and consolidate duplicates (hardlink or delete after backup)."})
	case wasteRatio > 0.15:
		r.Findings = append(r.Findings, Finding{ID: "DEDUPE-WASTE-HIGH", Title: "Notable storage waste from duplicates",
			Severity: "MEDIUM", Category: "storage", Score: 5.0,
			Description: fmt.Sprintf("%.1f%% of scanned bytes (%s) are redundant.", wasteRatio*100, humanBytes(res.wasted)),
			Remediation: "Consider de-duplicating the largest groups."})
	case wasteRatio > 0.03:
		r.Findings = append(r.Findings, Finding{ID: "DEDUPE-WASTE-LOW", Title: "Minor duplicate storage waste",
			Severity: "LOW", Category: "storage", Score: 2.0,
			Description: fmt.Sprintf("%.1f%% of scanned bytes are redundant.", wasteRatio*100)})
	}

	// Security-relevant duplicate findings.
	for _, g := range res.groups {
		if looksSensitive(g.files[0].path) {
			paths := []string{}
			for _, f := range g.files {
				paths = append(paths, f.path)
			}
			r.Findings = append(r.Findings, Finding{ID: "DEDUPE-SECRET-COPY", Title: "Sensitive file duplicated across locations",
				Severity: "HIGH", Category: "secret-sprawl", Score: 7.5, ATTCK: []string{"T1552", "T1552.001"},
				Description: "Multiple identical copies of a credential/secret-like file increase exposure surface and the chance one copy is world-readable or backed up insecurely.",
				Evidence:    strings.Join(paths, " | "), Location: g.files[0].path,
				Remediation: "Keep a single authoritative copy with least privilege; remove stray duplicates."})
		}
		for _, f := range g.files {
			if f.mode&0002 != 0 {
				r.Findings = append(r.Findings, Finding{ID: "DEDUPE-WORLD-WRITABLE", Title: "World-writable duplicate file",
					Severity: "MEDIUM", Category: "permissions", Score: 5.0, ATTCK: []string{"T1222"},
					Description: "A duplicate copy is world-writable; attackers can tamper with it independently of the original.",
					Evidence:    fmt.Sprintf("%s mode %o", f.path, f.mode.Perm()), Location: f.path,
					Remediation: "Tighten permissions (chmod o-w) or remove the stray copy."})
				break
			}
		}
		if g.files[0].mode&os.ModeSetuid != 0 {
			r.Findings = append(r.Findings, Finding{ID: "DEDUPE-SUID-COPY", Title: "Duplicated setuid binary",
				Severity: "HIGH", Category: "privilege", Score: 7.0, ATTCK: []string{"T1548.001"},
				Description: "A setuid binary exists in multiple copies, multiplying the privilege-escalation attack surface.",
				Location:    g.files[0].path})
		}
	}

	if len(res.groups) == 0 {
		r.Notes = append(r.Notes, "No exact duplicate content was found under the scan root.")
	}
	if res.linked > 0 {
		r.Stats = append(r.Stats, KV{"already_hardlinked", strconv.Itoa(res.linked) + " copies (not counted as waste)"})
	}
	if hw := len(res.warnings); hw > 0 {
		r.Stats = append(r.Stats, KV{"unreadable_or_skipped", strconv.Itoa(hw)})
	}
	r.Stats = append(r.Stats, ageAnalysis(res)...)
	for _, s := range renameSuggestions(res) {
		if len(r.Notes) < 25 {
			r.Notes = append(r.Notes, "rename: "+s)
		}
	}
	for _, w := range res.warnings {
		if len(r.Notes) < 20 {
			r.Notes = append(r.Notes, w)
		}
	}
	return r
}

// topGroupsRows renders the largest-waste groups for TUI tables.
func topGroupsRows(res *scanResult, n int) [][]string {
	rows := [][]string{}
	for i, g := range res.groups {
		if i >= n {
			break
		}
		rows = append(rows, []string{
			strconv.Itoa(len(g.files)),
			humanBytes(g.size),
			humanBytes(g.wasted),
			truncStr(g.hash, 12),
			truncStr(g.files[0].path, 44),
		})
	}
	return rows
}
