package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// ---------------------------------------------------------------------------
// Action plans (never executed by default — this tool is read-only)
// ---------------------------------------------------------------------------

type action struct {
	op     string // KEEP, DELETE, HARDLINK, MOVE
	path   string
	target string
	size   int64
}

type planConfig struct {
	strategy string // keep-oldest, keep-newest, keep-shortest-path
	op       string // delete, hardlink, move
	moveDir  string
	prefer   string // path prefix whose copies are kept first
}

// chooseKeeper picks the copy to keep. A keeper under prefer (if set) always
// wins over one outside it; the strategy breaks ties.
func chooseKeeper(files []*fileRec, strategy string, prefer ...string) int {
	pref := ""
	if len(prefer) > 0 {
		pref = prefer[0]
	}
	under := func(f *fileRec) bool { return pref != "" && strings.HasPrefix(f.path, pref) }
	best := 0
	for i := 1; i < len(files); i++ {
		if under(files[i]) != under(files[best]) {
			if under(files[i]) {
				best = i
			}
			continue
		}
		switch strategy {
		case "keep-newest":
			if files[i].modTime.After(files[best].modTime) {
				best = i
			}
		case "keep-shortest-path":
			if len(files[i].path) < len(files[best].path) {
				best = i
			}
		default: // keep-oldest
			if files[i].modTime.Before(files[best].modTime) {
				best = i
			}
		}
	}
	return best
}

func buildPlan(res *scanResult, pc planConfig) []action {
	var plan []action
	usedDst := map[string]bool{}
	for _, g := range res.groups {
		keep := chooseKeeper(g.files, pc.strategy, pc.prefer)
		keeper := g.files[keep]
		plan = append(plan, action{op: "KEEP", path: keeper.path, size: keeper.size})
		for i, f := range g.files {
			if i == keep {
				continue
			}
			// A copy that already shares the keeper's inode is a hardlink or a
			// symlink to it: touching it reclaims nothing, and deleting the
			// target of a symlink keeper would destroy the only data.
			if sameInode(f, keeper) {
				continue
			}
			switch pc.op {
			case "hardlink":
				plan = append(plan, action{op: "HARDLINK", path: f.path, target: keeper.path, size: f.size})
			case "move":
				// Duplicates very often share a basename across groups; give each
				// destination a unique name so one mv never clobbers another file.
				base := filepath.Base(f.path)
				dst := filepath.Join(pc.moveDir, base)
				for n := 1; usedDst[dst]; n++ {
					ext := filepath.Ext(base)
					dst = filepath.Join(pc.moveDir, fmt.Sprintf("%s.%d%s", strings.TrimSuffix(base, ext), n, ext))
				}
				usedDst[dst] = true
				plan = append(plan, action{op: "MOVE", path: f.path, target: dst, size: f.size})
			default:
				plan = append(plan, action{op: "DELETE", path: f.path, target: keeper.path, size: f.size})
			}
		}
	}
	return plan
}

func reclaimableBytes(plan []action) int64 {
	var n int64
	for _, a := range plan {
		if a.op == "DELETE" || a.op == "HARDLINK" || a.op == "MOVE" {
			n += a.size
		}
	}
	return n
}

// writePlanScript emits a shell script the operator can review and run manually.
// Every destructive line is guarded by `cmp -s keeper copy`, so a file that
// changed after the scan (or a hash collision) is left untouched and reported.
func writePlanScript(plan []action) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# ODedupe action plan — REVIEW before running. Generated read-only.\n")
	b.WriteString("# Each action re-checks byte equality with cmp first; mismatches are skipped.\n")
	b.WriteString("set -u\n")
	b.WriteString("skip() { echo \"SKIPPED (content differs or missing): $1\" >&2; }\n\n")
	keeper := ""
	for _, a := range plan {
		switch a.op {
		case "KEEP":
			keeper = a.path
			b.WriteString("# keep: " + shellQuote(a.path) + "\n")
		case "DELETE":
			b.WriteString("cmp -s -- " + shellQuote(keeper) + " " + shellQuote(a.path) + " && rm -f -- " + shellQuote(a.path) + " || skip " + shellQuote(a.path) + "\n")
		case "HARDLINK":
			b.WriteString("cmp -s -- " + shellQuote(a.target) + " " + shellQuote(a.path) + " && ln -f -- " + shellQuote(a.target) + " " + shellQuote(a.path) + " || skip " + shellQuote(a.path) + "\n")
		case "MOVE":
			b.WriteString("cmp -s -- " + shellQuote(keeper) + " " + shellQuote(a.path) + " && mkdir -p -- " + shellQuote(filepath.Dir(a.target)) + " && mv -n -- " + shellQuote(a.path) + " " + shellQuote(a.target) + " || skip " + shellQuote(a.path) + "\n")
		}
	}
	return b.String()
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
