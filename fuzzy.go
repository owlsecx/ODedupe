package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Fuzzy / near-duplicate detection (name + size proximity + head similarity)
// ---------------------------------------------------------------------------

type fuzzyPair struct {
	a, b  *fileRec
	score float64
	why   string
}

// fuzzyBucketCap bounds the files compared pairwise within one name stem.
const fuzzyBucketCap = 400

func fuzzyScan(recs []*fileRec, threshold float64) []fuzzyPair {
	var pairs []fuzzyPair
	// bucket by normalised name stem to keep it tractable
	byStem := map[string][]*fileRec{}
	for _, r := range recs {
		stem := normName(filepath.Base(r.path))
		byStem[stem] = append(byStem[stem], r)
	}
	for _, grp := range byStem {
		if len(grp) > fuzzyBucketCap { // generic stems ("index", "readme") explode pairwise
			grp = grp[:fuzzyBucketCap]
		}
		for i := 0; i < len(grp); i++ {
			for j := i + 1; j < len(grp); j++ {
				// Exact duplicates are already reported as groups; near-duplicate
				// means similar but not byte-identical.
				if grp[i].group >= 0 && grp[i].group == grp[j].group {
					continue
				}
				s, why := similarity(grp[i], grp[j])
				if s >= threshold {
					pairs = append(pairs, fuzzyPair{a: grp[i], b: grp[j], score: s, why: why})
				}
			}
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].score > pairs[j].score })
	return pairs
}

func normName(s string) string {
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, filepath.Ext(s))
	// strip common copy markers
	for _, m := range []string{" copy", "-copy", "_copy", " (1)", " (2)", "(1)", "(2)", "-1", "-2", " final", " v2", " v1"} {
		s = strings.ReplaceAll(s, m, "")
	}
	return strings.TrimSpace(s)
}

func similarity(a, b *fileRec) (float64, string) {
	nameSim := jaccard(filepath.Base(a.path), filepath.Base(b.path))
	sizeSim := 0.0
	if a.size > 0 && b.size > 0 {
		small, large := a.size, b.size
		if small > large {
			small, large = large, small
		}
		sizeSim = float64(small) / float64(large)
	}
	score := 0.6*nameSim + 0.4*sizeSim
	why := fmt.Sprintf("name=%.2f size=%.2f", nameSim, sizeSim)
	return score, why
}

// jaccard computes character-trigram Jaccard similarity of two strings.
func jaccard(a, b string) float64 {
	ta := trigrams(strings.ToLower(a))
	tb := trigrams(strings.ToLower(b))
	if len(ta) == 0 && len(tb) == 0 {
		return 1
	}
	inter := 0
	for k := range ta {
		if tb[k] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func trigrams(s string) map[string]bool {
	m := map[string]bool{}
	r := []rune("  " + s + "  ")
	for i := 0; i+3 <= len(r); i++ {
		m[string(r[i:i+3])] = true
	}
	return m
}

// levenshtein distance for close name detection.
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = minI(minI(cur[j-1]+1, prev[j]+1), prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}
