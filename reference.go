package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Part 8 — knowledge base of duplicate-prone file types and dedup guidance,
// plus a recommendations engine driven by scan results.
// ---------------------------------------------------------------------------

type dupHint struct {
	ext   string
	kind  string
	note  string
	risky bool
}

var dupProneTypes = []dupHint{
	{".jpg", "photo", "Camera imports and chat apps copy photos repeatedly; safe to hardlink.", false},
	{".jpeg", "photo", "Same as .jpg; watch for re-encoded near-duplicates (use --fuzzy).", false},
	{".png", "image", "Screenshots accumulate exact copies across folders.", false},
	{".heic", "photo", "iOS photo copies; may duplicate alongside converted .jpg.", false},
	{".mp4", "video", "Large videos dominate wasted space; prioritise these groups.", false},
	{".mov", "video", "Phone video copies; very high per-file waste.", false},
	{".zip", "archive", "Downloaded archives re-saved in multiple locations.", false},
	{".tar", "archive", "Backup tarballs commonly duplicated.", false},
	{".gz", "archive", "Compressed logs/backups duplicated by rotation copies.", false},
	{".pdf", "document", "Email attachments saved repeatedly.", false},
	{".docx", "document", "'final', 'final2', 'copy' versions — check --fuzzy.", false},
	{".xlsx", "document", "Spreadsheet copies; verify before deleting (data risk).", true},
	{".iso", "disk-image", "Huge installers; strong hardlink candidates.", false},
	{".vmdk", "vm-disk", "VM disks duplicated by snapshots/clones; verify carefully.", true},
	{".key", "secret", "Private keys MUST NOT be duplicated — consolidate to one copy.", true},
	{".pem", "secret", "Certificates/keys duplicated increase exposure.", true},
	{".env", "secret", "Env files with credentials duplicated across projects.", true},
	{".sql", "database", "DB dumps duplicated by backups; verify before removing.", true},
	{".log", "log", "Rotated/copied logs; often safe but check retention policy.", false},
	{".bak", "backup", "Explicit backup copies — intentional duplication.", true},
}

func hintForExt(ext string) (dupHint, bool) {
	ext = strings.ToLower(ext)
	for _, h := range dupProneTypes {
		if h.ext == ext {
			return h, true
		}
	}
	return dupHint{}, false
}

func printDupReference() {
	fmt.Println("  " + col("Duplicate-prone file types & guidance", CY+B))
	rows := [][]string{}
	for _, h := range dupProneTypes {
		risk := "ok"
		if h.risky {
			risk = "CAUTION"
		}
		rows = append(rows, []string{h.ext, h.kind, risk, truncStr(h.note, 44)})
	}
	table([]string{"EXT", "KIND", "RISK", "NOTE"}, rows)
}

// recommendations builds an ordered action list from a scan result.
func recommendations(res *scanResult) []string {
	var recs []string
	if len(res.groups) == 0 {
		return []string{"No exact duplicates found — nothing to reclaim."}
	}
	recs = append(recs, fmt.Sprintf("Start with the largest groups: the top group alone wastes %s.", humanBytes(res.groups[0].wasted)))
	if res.linked > 0 {
		recs = append(recs, fmt.Sprintf("%d copies already share storage (hardlinks) and were excluded from the reclaimable total.", res.linked))
	}
	risky := false
	for _, g := range res.groups {
		if h, ok := hintForExt(filepath.Ext(g.files[0].path)); ok && h.risky {
			risky = true
			break
		}
	}
	if risky {
		recs = append(recs, "CAUTION: some duplicates are secrets/databases/VM disks — verify and back up before removing.")
	}
	recs = append(recs, "Prefer --plan hardlink over delete: it reclaims space while keeping every path working.")
	recs = append(recs, "Always export a --script and review it before executing any destructive action.")
	recs = append(recs, "Re-run with --verify to confirm byte-identity and rule out hash collisions.")
	return recs
}

var moreDupTypes = []dupHint{
	{".gif", "image", "Meme/animation copies spread across chat exports.", false},
	{".webp", "image", "Browser-saved images; near-dupes of jpg/png.", false},
	{".raw", "photo", "Camera RAW originals; very large, high waste.", false},
	{".cr2", "photo", "Canon RAW; duplicated by import tools.", false},
	{".nef", "photo", "Nikon RAW; duplicated by import tools.", false},
	{".mkv", "video", "Media library duplicates; huge per-file waste.", false},
	{".avi", "video", "Legacy video copies.", false},
	{".flac", "audio", "Lossless audio duplicated across libraries.", false},
	{".mp3", "audio", "Music libraries re-import the same tracks.", false},
	{".wav", "audio", "Uncompressed audio; large duplicates.", false},
	{".7z", "archive", "Compressed archives duplicated on download.", false},
	{".rar", "archive", "Archive copies; verify contents before removing.", false},
	{".pptx", "document", "Presentation 'final' copies; use --fuzzy.", false},
	{".csv", "data", "Dataset snapshots duplicated across analyses.", true},
	{".json", "data", "Config/data snapshots duplicated across projects.", false},
	{".kdbx", "secret", "Password databases MUST stay single-copy.", true},
	{".ovpn", "secret", "VPN profiles with embedded keys duplicated.", true},
}

func allDupHints() []dupHint { return append(append([]dupHint{}, dupProneTypes...), moreDupTypes...) }

// wastedByKind aggregates reclaimable bytes by high-level file kind.
func wastedByKind(res *scanResult) []KV {
	kindOf := map[string]string{}
	for _, h := range allDupHints() {
		kindOf[h.ext] = h.kind
	}
	agg := map[string]int64{}
	for _, g := range res.groups {
		ext := strings.ToLower(filepath.Ext(g.files[0].path))
		kind := kindOf[ext]
		if kind == "" {
			kind = "other"
		}
		agg[kind] += refineWaste(g)
	}
	type kw struct {
		k string
		v int64
	}
	var list []kw
	for k, v := range agg {
		list = append(list, kw{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v })
	var out []KV
	for _, x := range list {
		out = append(out, KV{x.k, humanBytes(x.v)})
	}
	return out
}

// dedupHealthCard prints a compact posture summary.
func dedupHealthCard(res *scanResult) {
	rep := buildReport(res)
	rep.finalize()
	fmt.Println("  " + col("De-duplication health card", CY+B))
	fmt.Println()
	info("root            : " + res.cfg.root)
	info("files scanned   : " + commaInt(int64(res.total)))
	info("duplicate groups: " + commaInt(int64(len(res.groups))))
	info("reclaimable     : " + humanBytes(trueReclaimable(res)))
	info(fmt.Sprintf("posture grade   : %s (%.1f/100)", rep.Grade, rep.Score))
	fmt.Println()
	if wk := wastedByKind(res); len(wk) > 0 {
		fmt.Println("  " + col("waste by kind", CY+B))
		kvTable(wk)
	}
}

// kindDistribution returns the number of duplicate groups per file kind.
func kindDistribution(res *scanResult) map[string]int {
	kindOf := map[string]string{}
	for _, h := range allDupHints() {
		kindOf[h.ext] = h.kind
	}
	out := map[string]int{}
	for _, g := range res.groups {
		ext := strings.ToLower(filepath.Ext(g.files[0].path))
		k := kindOf[ext]
		if k == "" {
			k = "other"
		}
		out[k]++
	}
	return out
}
