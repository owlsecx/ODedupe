package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ============================================================================
//  ODedupe domain engine — content-addressed duplicate file hunter.
//  Strategy: group by size -> cheap head-hash -> full content hash, in parallel.
//  Produces de-duplication action plans (keep/delete/hardlink/move) plus a
//  wasted-space posture grade. Read-only by default; never mutates the FS.
// ============================================================================

type fileRec struct {
	path    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	headSum string
	fullSum string
	group   int
	dev     uint64 // device + inode identify the on-disk file; two paths with
	ino     uint64 // the same pair are hardlinks (or a symlink and its target)
	hasIno  bool
}

// sameInode reports whether two records are the same on-disk file.
func sameInode(a, b *fileRec) bool {
	return a.hasIno && b.hasIno && a.dev == b.dev && a.ino == b.ino
}

type dupGroup struct {
	hash   string
	size   int64
	files  []*fileRec
	wasted int64
}

type scanConfig struct {
	root        string
	minSize     int64
	maxSize     int64
	algo        string
	followLinks bool
	includeHid  bool
	workers     int
	exts        []string
	namePat     string
	excludes    []string // glob patterns matched against file and directory names
	prefer      string   // keeper preference: a path prefix that should win
}

func defaultConfig(root string) scanConfig {
	return scanConfig{root: root, minSize: 1, maxSize: 0, algo: "sha256", workers: 8}
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

func newHasher(algo string) func([]byte) string {
	switch strings.ToLower(algo) {
	case "md5":
		return func(b []byte) string { s := md5.Sum(b); return hex.EncodeToString(s[:]) }
	case "sha1":
		return func(b []byte) string { s := sha1.Sum(b); return hex.EncodeToString(s[:]) }
	default:
		return func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	}
}

func hashFileFull(path, algo string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var h io.Writer
	switch strings.ToLower(algo) {
	case "md5":
		m := md5.New()
		if _, err := io.Copy(m, f); err != nil {
			return "", err
		}
		return hex.EncodeToString(m.Sum(nil)), nil
	case "sha1":
		m := sha1.New()
		if _, err := io.Copy(m, f); err != nil {
			return "", err
		}
		return hex.EncodeToString(m.Sum(nil)), nil
	default:
		m := sha256.New()
		if _, err := io.Copy(m, f); err != nil {
			return "", err
		}
		_ = h
		return hex.EncodeToString(m.Sum(nil)), nil
	}
}

const headBytes = 4096

func hashFileHead(path, algo string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, headBytes)
	// io.ReadFull: a bare Read may legally return fewer bytes than are
	// available (network/FUSE filesystems), which would split real duplicates.
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", err
	}
	return newHasher(algo)(buf[:n]), nil
}

// ---------------------------------------------------------------------------
// Walk + collect
// ---------------------------------------------------------------------------

func collectFiles(cfg scanConfig) ([]*fileRec, []string, error) {
	if err := checkRoot(cfg.root); err != nil {
		return nil, nil, err
	}
	var recs []*fileRec
	var warns []string
	walkFn := func(path string, d os.DirEntry, err error) error {
		if err != nil {
			warns = append(warns, "access: "+path+": "+err.Error())
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != cfg.root && (excluded(name, cfg.excludes) ||
				(!cfg.includeHid && name != "." && strings.HasPrefix(name, "."))) {
				return filepath.SkipDir
			}
			return nil
		}
		if !cfg.includeHid && strings.HasPrefix(name, ".") {
			return nil
		}
		if excluded(name, cfg.excludes) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			warns = append(warns, "stat: "+path+": "+err.Error())
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !cfg.followLinks {
				return nil
			}
			// WalkDir reports the link itself (Lstat); resolve it so a link to a
			// regular file is scanned as that file. Links to directories are not
			// descended, which also rules out symlink loops.
			if info, err = os.Stat(path); err != nil {
				warns = append(warns, "symlink: "+path+": "+err.Error())
				return nil
			}
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		sz := info.Size()
		if sz < cfg.minSize {
			return nil
		}
		if cfg.maxSize > 0 && sz > cfg.maxSize {
			return nil
		}
		if len(cfg.exts) > 0 && !matchExt(name, cfg.exts) {
			return nil
		}
		if cfg.namePat != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(cfg.namePat)) {
			return nil
		}
		rec := &fileRec{path: path, size: sz, mode: info.Mode(), modTime: info.ModTime(), group: -1}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			rec.dev, rec.ino, rec.hasIno = uint64(st.Dev), uint64(st.Ino), true
		}
		recs = append(recs, rec)
		return nil
	}
	err := filepath.WalkDir(cfg.root, walkFn)
	return recs, warns, err
}

// excluded reports whether a file or directory name matches any --exclude glob.
func excluded(name string, pats []string) bool {
	for _, p := range pats {
		if p == "" {
			continue
		}
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

func matchExt(name string, exts []string) bool {
	e := strings.ToLower(filepath.Ext(name))
	for _, x := range exts {
		x = strings.ToLower(x)
		if !strings.HasPrefix(x, ".") {
			x = "." + x
		}
		if e == x {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Dedup pipeline
// ---------------------------------------------------------------------------

type scanResult struct {
	cfg        scanConfig
	total      int
	candidates int
	groups     []dupGroup
	totalBytes int64
	wasted     int64
	warnings   []string
	elapsed    time.Duration
	all        []*fileRec // every file that passed the filters (fuzzy scan needs non-duplicates too)
	linked     int        // copies that already share an inode with another copy
}

// checkRoot refuses what cannot be scanned: without it a typing error in the
// path looks like a tree without any duplicate.
func checkRoot(root string) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s: not a directory", root)
	}
	d, err := os.Open(root)
	if err != nil {
		return err
	}
	defer d.Close()
	if _, err = d.Readdirnames(1); err != nil && err != io.EOF {
		return err
	}
	return nil
}

func runScan(cfg scanConfig) (*scanResult, error) {
	if err := checkRoot(cfg.root); err != nil {
		return nil, err
	}
	start := time.Now()
	if cfg.workers < 1 {
		cfg.workers = 1
	}
	recs, warns, err := collectFiles(cfg)
	if err != nil {
		return nil, err
	}
	res := &scanResult{cfg: cfg, total: len(recs), warnings: warns, all: recs}
	// stage 1: group by size
	bySize := map[int64][]*fileRec{}
	for _, r := range recs {
		res.totalBytes += r.size
		bySize[r.size] = append(bySize[r.size], r)
	}
	// stage 2: for size-collisions, head-hash, then full-hash in parallel
	var toHash []*fileRec
	for _, grp := range bySize {
		if len(grp) < 2 {
			continue
		}
		toHash = append(toHash, grp...)
	}
	res.candidates = len(toHash)
	res.warnings = append(res.warnings, hashParallel(toHash, cfg, true)...)
	// group by (size, head)
	byHead := map[string][]*fileRec{}
	for _, r := range toHash {
		key := strconv.FormatInt(r.size, 10) + ":" + r.headSum
		byHead[key] = append(byHead[key], r)
	}
	var toFull []*fileRec
	for _, grp := range byHead {
		if len(grp) < 2 {
			continue
		}
		toFull = append(toFull, grp...)
	}
	res.warnings = append(res.warnings, hashParallel(toFull, cfg, false)...)
	byFull := map[string][]*fileRec{}
	for _, r := range toFull {
		if r.fullSum == "" {
			continue
		}
		byFull[r.fullSum] = append(byFull[r.fullSum], r)
	}
	for h, grp := range byFull {
		if len(grp) < 2 {
			continue
		}
		sort.Slice(grp, func(i, j int) bool { return grp[i].modTime.Before(grp[j].modTime) })
		// Waste counts distinct on-disk files beyond the first: hardlinked
		// copies (and symlinks to a copy) share storage and reclaim nothing.
		distinct := distinctInodes(grp)
		wasted := int64(distinct-1) * grp[0].size
		res.linked += len(grp) - distinct
		res.groups = append(res.groups, dupGroup{hash: h, size: grp[0].size, files: grp, wasted: wasted})
		res.wasted += wasted
	}
	sort.Slice(res.groups, func(i, j int) bool {
		if res.groups[i].wasted != res.groups[j].wasted {
			return res.groups[i].wasted > res.groups[j].wasted
		}
		return res.groups[i].hash < res.groups[j].hash
	})
	// Group ids follow the final (sorted) order so they match listings.
	for i, g := range res.groups {
		for _, r := range g.files {
			r.group = i
		}
	}
	res.elapsed = time.Since(start)
	return res, nil
}

// distinctInodes counts the distinct on-disk files among recs; records
// without inode information each count as their own file.
func distinctInodes(recs []*fileRec) int {
	seen := map[[2]uint64]bool{}
	n := 0
	for _, r := range recs {
		if !r.hasIno {
			n++
			continue
		}
		k := [2]uint64{r.dev, r.ino}
		if !seen[k] {
			seen[k] = true
			n++
		}
	}
	return n
}

// hashParallel fills headSum (head=true) or fullSum for recs using cfg.workers
// goroutines and returns one warning per file that could not be read, so
// unreadable files are reported instead of silently dropping out of groups.
func hashParallel(recs []*fileRec, cfg scanConfig, head bool) []string {
	if len(recs) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var warns []string
	ch := make(chan *fileRec, len(recs))
	for _, r := range recs {
		ch <- r
	}
	close(ch)
	for i := 0; i < cfg.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range ch {
				var s string
				var err error
				if head {
					s, err = hashFileHead(r.path, cfg.algo)
				} else {
					s, err = hashFileFull(r.path, cfg.algo)
				}
				if err != nil {
					mu.Lock()
					warns = append(warns, "hash: "+r.path+": "+err.Error())
					mu.Unlock()
					continue
				}
				if head {
					r.headSum = s
				} else {
					r.fullSum = s
				}
			}
		}()
	}
	wg.Wait()
	sort.Strings(warns)
	return warns
}

func allRecs(res *scanResult) []*fileRec {
	var out []*fileRec
	for _, g := range res.groups {
		out = append(out, g.files...)
	}
	return out
}
