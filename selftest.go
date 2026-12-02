package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func runSelfTest() {
	banner()
	info("running internal self-tests")
	fmt.Println()
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg(name)
		}
	}
	check("jaccard identical == 1", jaccard("hello.txt", "hello.txt") == 1)
	check("jaccard disjoint low", jaccard("abcdef", "zyxwvu") < 0.2)
	check("levenshtein kitten/sitting == 3", levenshtein("kitten", "sitting") == 3)
	check("parseSize 1K == 1024", parseSize("1K") == 1024)
	check("parseSize 2M", parseSize("2M") == 2*1024*1024)
	check("normName strips copy", normName("report copy.txt") == "report")
	check("matchExt jpg", matchExt("a.JPG", []string{"jpg"}))
	// hashing determinism via temp files
	dir, _ := os.MkdirTemp("", "odedupe-st-")
	defer os.RemoveAll(dir)
	p1 := filepath.Join(dir, "a")
	p2 := filepath.Join(dir, "b")
	os.WriteFile(p1, []byte("same-bytes"), 0644)
	os.WriteFile(p2, []byte("same-bytes"), 0644)
	h1, _ := hashFileFull(p1, "sha256")
	h2, _ := hashFileFull(p2, "sha256")
	check("identical content same hash", h1 == h2 && h1 != "")
	os.WriteFile(p2, []byte("different"), 0644)
	h3, _ := hashFileFull(p2, "sha256")
	check("different content different hash", h1 != h3)
	// end-to-end scan
	os.WriteFile(p2, []byte("same-bytes"), 0644)
	res, _ := runScan(defaultConfig(dir))
	check("scan finds one dup group", len(res.groups) == 1)
	keep := chooseKeeper(res.groups[0].files, "keep-shortest-path")
	check("chooseKeeper returns valid index", keep >= 0 && keep < len(res.groups[0].files))
	check("chooseKeeper honours --prefer", chooseKeeper([]*fileRec{{path: "/a/f"}, {path: "/keep/f"}}, "keep-shortest-path", "/keep/") == 1)

	check("parseSize 512B == 512", parseSize("512B") == 512)
	check("parseSize 1.5G", parseSize("1.5G") == 3*(1<<29))
	check("parseSize 4KiB", parseSize("4KiB") == 4096)
	check("exclude glob matches", excluded("node_modules", []string{".git", "node_*"}) && !excluded("src", []string{"node_*"}))

	// Hardlinks share storage: two names, one inode -> no waste, no plan action.
	p3 := filepath.Join(dir, "c")
	os.Link(p1, p3)
	res, _ = runScan(defaultConfig(dir))
	check("hardlink not counted as waste", len(res.groups) == 1 && res.linked == 1 && res.wasted == int64(len("same-bytes")))
	dels := 0
	for _, a := range buildPlan(res, planConfig{op: "delete"}) {
		if a.op == "DELETE" {
			dels++
		}
	}
	check("plan skips already-hardlinked copy", dels == 1)

	// Symlink to a duplicate is followed and resolved to its target's inode;
	// the plan must never delete the data a symlink keeper points at.
	link := filepath.Join(dir, "d-link")
	os.Symlink(p2, link)
	cfgL := defaultConfig(dir)
	cfgL.followLinks = true
	resL, _ := runScan(cfgL)
	check("follow-symlinks scans link targets", len(resL.all) == 4)
	safe := true
	keepPath := ""
	for _, a := range buildPlan(resL, planConfig{op: "delete", strategy: "keep-shortest-path"}) {
		if a.op == "KEEP" {
			keepPath = a.path
		}
		if a.op == "DELETE" && ((keepPath == link && a.path == p2) || (keepPath == p2 && a.path == link)) {
			safe = false
		}
	}
	check("symlink and its target never delete each other", safe)

	// Move plan: the same basename in two groups must not collide.
	mres := &scanResult{groups: []dupGroup{
		{files: []*fileRec{{path: "/a/x.txt"}, {path: "/b/x.txt"}}},
		{files: []*fileRec{{path: "/c/x.txt"}, {path: "/d/x.txt"}}},
	}}
	dsts := map[string]bool{}
	collide := false
	for _, a := range buildPlan(mres, planConfig{op: "move", moveDir: "/q"}) {
		if a.op == "MOVE" {
			collide = collide || dsts[a.target]
			dsts[a.target] = true
		}
	}
	check("move plan gives unique destinations", !collide && len(dsts) == 2)
	check("plan script guards with cmp", strings.Contains(writePlanScript(buildPlan(res, planConfig{op: "delete"})), "cmp -s -- "))

	// Fuzzy looks beyond exact groups: a near-copy is found.
	fdir, _ := os.MkdirTemp("", "odedupe-fz-")
	defer os.RemoveAll(fdir)
	os.WriteFile(filepath.Join(fdir, "report.txt"), []byte(strings.Repeat("a", 1000)), 0644)
	os.WriteFile(filepath.Join(fdir, "report copy.txt"), []byte(strings.Repeat("b", 990)), 0644)
	fres, _ := runScan(defaultConfig(fdir))
	check("fuzzy finds non-identical near-copy", len(fres.groups) == 0 && len(fuzzyScan(fres.all, 0.5)) == 1)

	// A duplicate directory needs ALL its files duplicated, not one shared file.
	ddir, _ := os.MkdirTemp("", "odedupe-dd-")
	defer os.RemoveAll(ddir)
	for _, rel := range []string{"x/1", "y/1", "z/1"} {
		os.MkdirAll(filepath.Join(ddir, filepath.Dir(rel)), 0755)
		os.WriteFile(filepath.Join(ddir, rel), []byte("shared"), 0644)
	}
	os.WriteFile(filepath.Join(ddir, "z", "only-in-z"), []byte("unique"), 0644)
	dres, _ := runScan(defaultConfig(ddir))
	dd := duplicateDirectories(dres)
	check("dup-dirs pairs x/y, excludes partial z", len(dd) == 1 && len(dd[0]) == 2 && !strings.HasSuffix(dd[0][1], "z"))

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
	} else {
		errMsg(fmt.Sprintf("%d passed, %d failed", pass, fail))
		os.Exit(1)
	}
}
