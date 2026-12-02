package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Part 6 — extension/dir statistics, duplicate-directory detection, size
// histogram, manifest baseline + diff, byte-exact verification, largest/empty.
// ---------------------------------------------------------------------------

type extStat struct {
	ext   string
	count int
	bytes int64
	dups  int
}

func extensionStats(res *scanResult) []extStat {
	m := map[string]*extStat{}
	for _, g := range res.groups {
		for _, f := range g.files {
			e := strings.ToLower(filepath.Ext(f.path))
			if e == "" {
				e = "(none)"
			}
			if m[e] == nil {
				m[e] = &extStat{ext: e}
			}
			m[e].count++
			m[e].bytes += f.size
			m[e].dups++
		}
	}
	var out []extStat
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].bytes > out[j].bytes })
	return out
}

func allExtensionStats(recs []*fileRec) []extStat {
	m := map[string]*extStat{}
	for _, f := range recs {
		e := strings.ToLower(filepath.Ext(f.path))
		if e == "" {
			e = "(none)"
		}
		if m[e] == nil {
			m[e] = &extStat{ext: e}
		}
		m[e].count++
		m[e].bytes += f.size
	}
	var out []extStat
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].bytes > out[j].bytes })
	return out
}

func printExtStats(stats []extStat, totalBytes int64) {
	rows := [][]string{}
	for i, s := range stats {
		if i >= 20 {
			break
		}
		frac := 0.0
		if totalBytes > 0 {
			frac = float64(s.bytes) / float64(totalBytes)
		}
		rows = append(rows, []string{s.ext, strconv.Itoa(s.count), humanBytes(s.bytes), asciiBar(frac, 16)})
	}
	table([]string{"EXT", "FILES", "BYTES", "SHARE"}, rows)
}

// ---------------------------------------------------------------------------
// Directory-level duplicate concentration
// ---------------------------------------------------------------------------

type dirStat struct {
	dir    string
	dups   int
	wasted int64
}

func directoryStats(res *scanResult) []dirStat {
	m := map[string]*dirStat{}
	for _, g := range res.groups {
		for i, f := range g.files {
			if i == 0 {
				continue // first is the keeper
			}
			d := filepath.Dir(f.path)
			if m[d] == nil {
				m[d] = &dirStat{dir: d}
			}
			m[d].dups++
			m[d].wasted += f.size
		}
	}
	var out []dirStat
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].wasted > out[j].wasted })
	return out
}

func printDirStats(stats []dirStat) {
	rows := [][]string{}
	for i, s := range stats {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{strconv.Itoa(s.dups), humanBytes(s.wasted), truncStr(s.dir, 50)})
	}
	table([]string{"REDUNDANT", "WASTED", "DIRECTORY"}, rows)
}

// ---------------------------------------------------------------------------
// Duplicate-directory detection: directories whose file-content sets match.
// ---------------------------------------------------------------------------

// duplicateDirectories finds directories whose entire (filtered) file set is
// byte-identical to another directory's. A directory qualifies only when every
// file in it belongs to a duplicate group — sharing a few duplicates with
// another directory does not make the two directories copies of each other.
func duplicateDirectories(res *scanResult) [][]string {
	perDir := map[string][]*fileRec{}
	for _, f := range res.all {
		d := filepath.Dir(f.path)
		perDir[d] = append(perDir[d], f)
	}
	byFP := map[string][]string{}
	for d, files := range perDir {
		sums := make([]string, 0, len(files))
		whole := true
		for _, f := range files {
			if f.group < 0 || f.fullSum == "" {
				whole = false
				break
			}
			sums = append(sums, f.fullSum)
		}
		if !whole {
			continue
		}
		sort.Strings(sums)
		h := sha256.Sum256([]byte(strings.Join(sums, "|")))
		fp := hex.EncodeToString(h[:])
		byFP[fp] = append(byFP[fp], d)
	}
	var out [][]string
	for _, grp := range byFP {
		if len(grp) > 1 {
			sort.Strings(grp)
			out = append(out, grp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// ---------------------------------------------------------------------------
// Size histogram
// ---------------------------------------------------------------------------

func sizeHistogram(recs []*fileRec) []KV {
	buckets := []struct {
		label string
		lo    int64
		hi    int64
	}{
		{"0-1K", 0, 1024},
		{"1K-10K", 1024, 10 * 1024},
		{"10K-100K", 10 * 1024, 100 * 1024},
		{"100K-1M", 100 * 1024, 1024 * 1024},
		{"1M-10M", 1024 * 1024, 10 * 1024 * 1024},
		{"10M-100M", 10 * 1024 * 1024, 100 * 1024 * 1024},
		{"100M-1G", 100 * 1024 * 1024, 1024 * 1024 * 1024},
		{">1G", 1024 * 1024 * 1024, 1 << 62},
	}
	counts := make([]int, len(buckets))
	maxC := 1
	for _, f := range recs {
		for i, b := range buckets {
			if f.size >= b.lo && f.size < b.hi {
				counts[i]++
				if counts[i] > maxC {
					maxC = counts[i]
				}
				break
			}
		}
	}
	var out []KV
	for i, b := range buckets {
		out = append(out, KV{b.label, fmt.Sprintf("%5d %s", counts[i], asciiBar(float64(counts[i])/float64(maxC), 24))})
	}
	return out
}

// ---------------------------------------------------------------------------
// Largest / empty files
// ---------------------------------------------------------------------------

func largestFiles(recs []*fileRec, n int) []*fileRec {
	cp := make([]*fileRec, len(recs))
	copy(cp, recs)
	sort.Slice(cp, func(i, j int) bool { return cp[i].size > cp[j].size })
	if len(cp) > n {
		cp = cp[:n]
	}
	return cp
}

func emptyFiles(cfg scanConfig) []string {
	c := cfg
	c.minSize = 0
	c.maxSize = 0
	recs, _, _ := collectFiles(c)
	var out []string
	for _, r := range recs {
		if r.size == 0 {
			out = append(out, r.path)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Age analysis
// ---------------------------------------------------------------------------

func ageAnalysis(res *scanResult) []KV {
	if len(res.groups) == 0 {
		return nil
	}
	var oldest, newest time.Time
	first := true
	var totalAge time.Duration
	count := 0
	for _, g := range res.groups {
		for _, f := range g.files {
			if first {
				oldest, newest = f.modTime, f.modTime
				first = false
			}
			if f.modTime.Before(oldest) {
				oldest = f.modTime
			}
			if f.modTime.After(newest) {
				newest = f.modTime
			}
			totalAge += time.Since(f.modTime)
			count++
		}
	}
	avg := time.Duration(0)
	if count > 0 {
		avg = totalAge / time.Duration(count)
	}
	return []KV{
		{"dup_oldest_mtime", oldest.Format("2006-01-02")},
		{"dup_newest_mtime", newest.Format("2006-01-02")},
		{"dup_span", newest.Sub(oldest).Round(time.Hour).String()},
		{"dup_avg_age_days", strconv.FormatInt(int64(avg.Hours()/24), 10)},
	}
}

// ---------------------------------------------------------------------------
// Rename suggestions (inconsistent naming of identical content)
// ---------------------------------------------------------------------------

func renameSuggestions(res *scanResult) []string {
	var out []string
	for _, g := range res.groups {
		if len(g.files) < 2 {
			continue
		}
		base0 := filepath.Base(g.files[0].path)
		for _, f := range g.files[1:] {
			b := filepath.Base(f.path)
			if b != base0 {
				dist := levenshtein(base0, b)
				if dist > 0 && dist <= maxI(3, len(base0)/3) {
					out = append(out, fmt.Sprintf("'%s' vs '%s' (edit distance %d) — identical content, differing names", base0, b, dist))
				}
			}
		}
		if len(out) >= 30 {
			break
		}
	}
	return out
}
