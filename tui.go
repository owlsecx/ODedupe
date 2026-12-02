package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Interactive TUI
// ---------------------------------------------------------------------------

// tuiActions is the interactive menu, in display order; the dispatcher below
// indexes the same slice, so labels and handlers cannot drift apart.
var tuiActions = []struct {
	name, desc string
	run        func()
}{
	{"Scan a directory", "Exact duplicates: size → head → full hash", tuiScan},
	{"Fuzzy near-duplicate scan", "Similar names + sizes, not exact copies", tuiFuzzy},
	{"Top waste groups", "Largest reclaimable duplicate groups", tuiTop},
	{"Build action plan (dry-run)", "Preview delete / hardlink / move", tuiPlan},
	{"Write reviewable plan script", "Shell script with cmp safety guards", tuiScript},
	{"Export last report", "txt / md / json / csv / sarif", tuiExport},
	{"Extension statistics", "Duplicate bytes per file extension", tuiExtStats},
	{"Directory hot-spots", "Directories holding the most waste", tuiDirStats},
	{"Duplicate directories", "Whole directories with identical content", tuiDupDirs},
	{"Size histogram", "Duplicate files by size bucket", tuiHist},
	{"Byte-exact verify", "Byte-compare groups, rule out collisions", tuiVerify},
	{"List all groups", "Every group with keeper and copies", tuiListGroups},
	{"Age analysis", "Modification-time spread of duplicates", tuiAge},
	{"Health card", "Grade, reclaimable bytes, waste by kind", tuiHealth},
	{"File-type reference & advice", "Duplicate-prone types and guidance", tuiReference},
	{"Self-test", "Built-in correctness checks", func() { clear(); runSelfTest(); pause() }},
}

func interactive() {
	for {
		items := make([]menuItem, len(tuiActions))
		for i, a := range tuiActions {
			items[i] = menuItem{key: fmt.Sprintf("%02d", i+1), name: a.name, desc: a.desc, clr: CY + B}
		}
		choice := strings.TrimSpace(menu(TAGLINE, items))
		if choice == "0" || choice == "00" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "exit") {
			clear()
			banner()
			okMsg("Session closed. Read-only by design — nothing was modified.")
			return
		}
		if strings.EqualFold(choice, "h") || strings.EqualFold(choice, "help") || choice == "?" {
			tuiHelp()
			continue
		}
		// Accept both "1" and the displayed "01".
		n, err := strconv.Atoi(choice)
		if err != nil || n < 1 || n > len(tuiActions) {
			if choice != "" {
				warnMsg("unknown selection")
				pause()
			}
			continue
		}
		tuiActions[n-1].run()
	}
}

func tuiScan() {
	clear()
	banner()
	p := prompt("directory to scan")
	if p == "" {
		return
	}
	cfg := defaultConfig(p)
	cfg.minSize = parseSize(prompt("min size (e.g. 1K, blank=1)"))
	if cfg.minSize < 1 {
		cfg.minSize = 1
	}
	algo := prompt("algo sha256/sha1/md5 (blank=sha256)")
	if algo != "" {
		cfg.algo = algo
	}
	cfg.excludes = splitTrim(prompt("exclude globs, comma list (blank=none)"))
	info("scanning...")
	res, err := runScan(cfg)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	lastResult = res
	lastReport = buildReport(res)
	fmt.Println()
	sectionHeader("Scan summary")
	kvTable(lastReport.Stats)
	fmt.Println()
	showFindingsTUI(lastReport)
	pause()
}

func tuiFuzzy() {
	clear()
	banner()
	if lastResult == nil {
		warnMsg("run a scan first")
		pause()
		return
	}
	thr := 0.75
	if v, err := strconv.ParseFloat(prompt("threshold 0..1 (blank=0.75)"), 64); err == nil {
		thr = v
	}
	fp := fuzzyScan(lastResult.all, thr)
	rows := [][]string{}
	for i, p := range fp {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{fmt.Sprintf("%.2f", p.score), truncStr(filepath.Base(p.a.path), 24), truncStr(filepath.Base(p.b.path), 24)})
	}
	if len(rows) == 0 {
		okMsg("no near-duplicates above threshold")
	} else {
		table([]string{"SCORE", "A", "B"}, rows)
	}
	pause()
}

func tuiTop() {
	clear()
	banner()
	if lastResult == nil {
		warnMsg("run a scan first")
		pause()
		return
	}
	table([]string{"COPIES", "SIZE", "WASTED", "HASH", "KEEPER"}, topGroupsRows(lastResult, 20))
	pause()
}

func tuiPlan() {
	clear()
	banner()
	if lastResult == nil {
		warnMsg("run a scan first")
		pause()
		return
	}
	op := prompt("op delete/hardlink/move (blank=delete)")
	if op == "" {
		op = "delete"
	}
	strat := prompt("strategy keep-oldest/keep-newest/keep-shortest-path")
	if strat == "" {
		strat = "keep-oldest"
	}
	pc := planConfig{strategy: strat, op: op}
	if op == "move" {
		if pc.moveDir = prompt("move destination dir"); pc.moveDir == "" {
			warnMsg("move needs a destination directory")
			pause()
			return
		}
	}
	pl := buildPlan(lastResult, pc)
	okMsg(fmt.Sprintf("plan has %d actions; would reclaim %s", len(pl), humanBytes(reclaimableBytes(pl))))
	shown := 0
	for _, a := range pl {
		if a.op == "KEEP" {
			continue
		}
		info(a.op + " " + truncStr(a.path, 50))
		shown++
		if shown >= 15 {
			info("... (truncated)")
			break
		}
	}
	warnMsg("this is a DRY-RUN preview; ODedupe never modifies files")
	pause()
}

func tuiScript() {
	clear()
	banner()
	if lastResult == nil {
		warnMsg("run a scan first")
		pause()
		return
	}
	op := prompt("op delete/hardlink/move")
	if op == "" {
		op = "delete"
	}
	path := prompt("script output path")
	if path == "" {
		return
	}
	pc := planConfig{strategy: "keep-oldest", op: op}
	if op == "move" {
		if pc.moveDir = prompt("move destination dir"); pc.moveDir == "" {
			warnMsg("move needs a destination directory")
			pause()
			return
		}
	}
	pl := buildPlan(lastResult, pc)
	if err := os.WriteFile(path, []byte(writePlanScript(pl)), 0755); err != nil {
		errMsg(err.Error())
	} else {
		okMsg("wrote reviewable script to " + path + " — inspect before running")
	}
	pause()
}

func tuiExport() {
	clear()
	banner()
	if lastReport == nil {
		warnMsg("no report yet — run a scan first")
		pause()
		return
	}
	f := prompt("format txt/md/json/csv/sarif")
	o := prompt("output file (blank=stdout)")
	if err := emit(lastReport, f, o); err != nil {
		errMsg(err.Error())
	}
	pause()
}

func requireScan() bool {
	if lastResult == nil {
		warnMsg("run a scan first")
		pause()
		return false
	}
	return true
}

func tuiExtStats() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	printExtStats(extensionStats(lastResult), lastResult.totalBytes)
	pause()
}

func tuiDirStats() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	printDirStats(directoryStats(lastResult))
	pause()
}

func tuiDupDirs() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	dd := duplicateDirectories(lastResult)
	if len(dd) == 0 {
		okMsg("no fully-duplicated directories detected")
	} else {
		for _, grp := range dd {
			okMsg("duplicate set:")
			for _, p := range grp {
				info("  " + p)
			}
		}
	}
	pause()
}

func tuiHist() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	kvTable(sizeHistogram(allRecs(lastResult)))
	pause()
}

func tuiVerify() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	conf, mis := verifyGroups(lastResult)
	okMsg(fmt.Sprintf("byte-verified %d pairs", conf))
	if mis > 0 {
		errMsg(fmt.Sprintf("%d hash collisions detected (bytes differ!)", mis))
	} else {
		okMsg("no hash collisions — all duplicates are byte-identical")
	}
	pause()
}

func tuiListGroups() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	fmt.Print(listAllGroups(lastResult))
	pause()
}

func tuiAge() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	kv := ageAnalysis(lastResult)
	if kv == nil {
		okMsg("no duplicates to analyse")
	} else {
		kvTable(kv)
	}
	pause()
}

func tuiReference() {
	clear()
	banner()
	printDupReference()
	fmt.Println()
	if lastResult != nil {
		fmt.Println("  " + col("Recommendations", CY+B))
		for _, r := range recommendations(lastResult) {
			info(r)
		}
	}
	pause()
}

func tuiHealth() {
	clear()
	banner()
	if !requireScan() {
		return
	}
	dedupHealthCard(lastResult)
	pause()
}
