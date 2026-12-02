package main

import (
	"bytes"
	"encoding/json"
	"os"
	"time"
)

// ---------------------------------------------------------------------------
// Manifest baseline + diff (save a content map, compare later)
// ---------------------------------------------------------------------------

type manifestEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Hash string `json:"hash"`
}

type manifest struct {
	Root    string          `json:"root"`
	Algo    string          `json:"algo"`
	Created string          `json:"created"`
	Entries []manifestEntry `json:"entries"`
}

func buildManifest(cfg scanConfig) (*manifest, error) {
	recs, _, err := collectFiles(cfg)
	if err != nil {
		return nil, err
	}
	hashParallel(recs, cfg, false)
	m := &manifest{Root: cfg.root, Algo: cfg.algo, Created: time.Now().Format(time.RFC3339)}
	for _, r := range recs {
		m.Entries = append(m.Entries, manifestEntry{Path: r.path, Size: r.size, Hash: r.fullSum})
	}
	return m, nil
}

func saveManifest(m *manifest, path string) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0644)
}

func loadManifest(path string) (*manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

type manifestDiff struct {
	added    []string
	removed  []string
	modified []string
	moved    [][2]string
}

func diffManifests(old, cur *manifest) manifestDiff {
	var d manifestDiff
	oldByPath := map[string]manifestEntry{}
	oldByHash := map[string]string{}
	for _, e := range old.Entries {
		oldByPath[e.Path] = e
		oldByHash[e.Hash] = e.Path
	}
	curByPath := map[string]manifestEntry{}
	curHashes := map[string]bool{}
	for _, e := range cur.Entries {
		curByPath[e.Path] = e
		curHashes[e.Hash] = true
		if o, ok := oldByPath[e.Path]; ok {
			if o.Hash != e.Hash {
				d.modified = append(d.modified, e.Path)
			}
		} else {
			if op, ok := oldByHash[e.Hash]; ok {
				d.moved = append(d.moved, [2]string{op, e.Path})
			} else {
				d.added = append(d.added, e.Path)
			}
		}
	}
	for _, e := range old.Entries {
		if _, ok := curByPath[e.Path]; !ok {
			if !curHashes[e.Hash] {
				d.removed = append(d.removed, e.Path)
			}
		}
	}
	return d
}
