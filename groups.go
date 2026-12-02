package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Part 7 — inode/hardlink awareness, detailed group listing, group exports,
// age analysis, and rename suggestions.
// ---------------------------------------------------------------------------

// alreadyLinked reports whether two records are the same on-disk file
// (hardlinked, or a followed symlink), meaning they consume no extra space.
func alreadyLinked(a, b *fileRec) bool { return sameInode(a, b) }

// refineWaste is a group's true reclaimable size; runScan already discounts
// copies that share an inode.
func refineWaste(g dupGroup) int64 { return g.wasted }

func trueReclaimable(res *scanResult) int64 { return res.wasted }

func countAlreadyLinked(res *scanResult) int { return res.linked }

// ---------------------------------------------------------------------------
// Detailed group listing + exports
// ---------------------------------------------------------------------------

func listAllGroups(res *scanResult) string {
	var b strings.Builder
	for i, g := range res.groups {
		b.WriteString(fmt.Sprintf("\nGroup %d  hash=%s  size=%s  copies=%d  wasted=%s\n",
			i+1, truncStr(g.hash, 16), humanBytes(g.size), len(g.files), humanBytes(refineWaste(g))))
		for j, f := range g.files {
			tag := "copy"
			if j == 0 {
				tag = "KEEP"
			}
			linked := ""
			if j > 0 && alreadyLinked(g.files[0], f) {
				linked = " [already hardlinked]"
			}
			b.WriteString(fmt.Sprintf("  [%s] %s  (%s)%s\n", tag, f.path, f.modTime.Format("2006-01-02 15:04"), linked))
		}
	}
	if len(res.groups) == 0 {
		b.WriteString("\n(no duplicate groups)\n")
	}
	return b.String()
}

type groupJSON struct {
	Hash   string   `json:"hash"`
	Size   int64    `json:"size"`
	Wasted int64    `json:"wasted"`
	Files  []string `json:"files"`
}

func exportGroupsJSON(res *scanResult) string {
	var gs []groupJSON
	for _, g := range res.groups {
		var files []string
		for _, f := range g.files {
			files = append(files, f.path)
		}
		gs = append(gs, groupJSON{Hash: g.hash, Size: g.size, Wasted: refineWaste(g), Files: files})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	_ = enc.Encode(gs)
	return buf.String()
}

func exportGroupsCSV(res *scanResult) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"group", "role", "hash", "size", "modified", "path"})
	for i, g := range res.groups {
		for j, f := range g.files {
			role := "copy"
			if j == 0 {
				role = "keep"
			}
			w.Write([]string{strconv.Itoa(i + 1), role, g.hash, strconv.FormatInt(f.size, 10), f.modTime.Format(time.RFC3339), f.path})
		}
	}
	w.Flush()
	return buf.String()
}
