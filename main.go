// ODedupe — Duplicate File Hunter
// Part of the OWL security suite.  Author: khaled.s.haddad   Site: owlsec.org
// Language: Go (stdlib only, CGO disabled, static single-file build).
//
// ODedupe is a professional, offline-first Duplicate File Hunter with an interactive cyan owl
// TUI and a full CLI (flag-based) supporting txt|md|json|csv|sarif exports, MITRE
// ATT&CK tagging on findings where meaningful, and A+..F posture grading.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

func usage() {
	banner()
	w := os.Stdout
	fmt.Fprintln(w, col("  USAGE", CY+B)+"  "+APPNAME+" [flags]")
	fmt.Fprintln(w, col("  No flags → interactive TUI.  Flags → one-shot CLI. Read-only; never deletes.", GY))
	fmt.Fprintln(w)
	printHelpSection("SCAN", []string{
		"--path DIR         root directory to scan (required for CLI)",
		"--min-size SIZE    ignore files smaller than SIZE (512, 4K, 1.5M, 2G, 1T)",
		"--max-size SIZE    ignore files larger than SIZE",
		"--algo A           hash: sha256 (default), sha1, md5",
		"--workers N        parallel hash workers (default 8)",
		"--ext LIST         comma list of extensions to include (e.g. jpg,png)",
		"--name SUB         only files whose name contains SUB",
		"--hidden           include dotfiles/dotdirs",
		"--exclude GLOBS    comma globs to skip by name (e.g. node_modules,.git,*.tmp)",
		"--follow-symlinks  follow symbolic links to files (hardlink/symlink-aware)",
		"--ext-stats        add per-extension duplicate breakdown",
		"--dir-stats        add directory duplicate hot-spots",
		"--dup-dirs         detect fully-duplicated directories",
		"--histogram        add file-size histogram",
		"--verify           byte-compare dup groups (catch hash collisions)",
		"--largest N        list N largest duplicate files",
		"--empty            count empty (zero-byte) files",
		"--manifest FILE    save a content manifest and exit",
		"--baseline FILE    diff current tree against a saved manifest",
		"--list             print a detailed listing of every duplicate group",
		"--groups-json FILE export duplicate groups as JSON",
		"--groups-csv FILE  export duplicate groups as CSV",
		"--reference        print duplicate-prone file-type guidance",
	})
	printHelpSection("FUZZY", []string{
		"--fuzzy            also report near-duplicates (similar, not byte-identical)",
		"--fuzzy-threshold  similarity 0..1 (default 0.75)",
	})
	printHelpSection("ACTION PLAN (never auto-executed)", []string{
		"--plan OP          delete | hardlink | move",
		"--strategy S       keep-oldest (default) | keep-newest | keep-shortest-path",
		"--move-dir DIR     destination for --plan move (required for move)",
		"--prefer PREFIX    always keep the copy under PREFIX when a group has one",
		"--script FILE      write a reviewable shell script (each action cmp-guarded)",
	})
	printHelpSection("REPORTING", []string{
		"--format FMT       txt|md|json|csv|sarif|html (default: by the ending of --output)",
		"--output FILE      write report to FILE (default stdout)",
		"--no-color         disable ANSI colour",
	})
	printHelpSection("GENERAL", []string{
		"--demo             self-contained demo on synthetic temp files",
		"--selftest         internal correctness tests",
		"--version          print version",
		"-h, --help         this help",
	})
	printHelpSection("EXAMPLES", []string{
		APPNAME + " --path ~/Downloads --min-size 1M --fuzzy",
		APPNAME + " --path /data --plan hardlink --script plan.sh",
		APPNAME + " --path . --format json --output dups.json",
	})
	line(64)
}

func printVersion() {
	fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, SUITE)
	fmt.Printf("Author : %s\nWebsite: %s\n", AUTHOR, WEBSITE)
	fmt.Println("Build  : Go stdlib, static (CGO disabled)")
}

var lastResult *scanResult

var lastReport *Report

func main() {
	var (
		path     string
		minSize  string
		maxSize  string
		algo     string
		workers  int
		ext      string
		namePat  string
		hidden   bool
		follow   bool
		fuzzy    bool
		fuzzyThr float64
		plan     string
		strategy string
		moveDir  string
		script   string
		format   string
		output   string
		nocolor  bool
		demo     bool
		selftest bool
		showVer  bool
	)
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = usage
	fs.StringVar(&path, "path", "", "")
	fs.StringVar(&path, "target", "", "")
	fs.StringVar(&minSize, "min-size", "1", "")
	fs.StringVar(&maxSize, "max-size", "0", "")
	fs.StringVar(&algo, "algo", "sha256", "")
	fs.IntVar(&workers, "workers", 8, "")
	fs.StringVar(&ext, "ext", "", "")
	fs.StringVar(&namePat, "name", "", "")
	fs.BoolVar(&hidden, "hidden", false, "")
	fs.BoolVar(&follow, "follow-symlinks", false, "")
	fs.BoolVar(&fuzzy, "fuzzy", false, "")
	fs.Float64Var(&fuzzyThr, "fuzzy-threshold", 0.75, "")
	fs.StringVar(&plan, "plan", "", "")
	fs.StringVar(&strategy, "strategy", "keep-oldest", "")
	fs.StringVar(&moveDir, "move-dir", "", "")
	fs.StringVar(&script, "script", "", "")
	fs.StringVar(&format, "format", "", "")
	fs.StringVar(&output, "output", "", "")
	fs.BoolVar(&nocolor, "no-color", false, "")
	fs.BoolVar(&demo, "demo", false, "")
	fs.BoolVar(&selftest, "selftest", false, "")
	fs.BoolVar(&showVer, "version", false, "")
	extStatsF := fs.Bool("ext-stats", false, "")
	dirStatsF := fs.Bool("dir-stats", false, "")
	dupDirsF := fs.Bool("dup-dirs", false, "")
	histoF := fs.Bool("histogram", false, "")
	verifyF := fs.Bool("verify", false, "")
	largestF := fs.Int("largest", 0, "")
	emptyF := fs.Bool("empty", false, "")
	manifestOut := fs.String("manifest", "", "")
	baselineF := fs.String("baseline", "", "")
	listF := fs.Bool("list", false, "")
	groupsJSONF := fs.String("groups-json", "", "")
	groupsCSVF := fs.String("groups-csv", "", "")
	referenceF := fs.Bool("reference", false, "")
	excludeF := fs.String("exclude", "", "")
	preferF := fs.String("prefer", "", "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return
		}
		errMsg(err.Error())
		os.Exit(2)
	}
	if nocolor {
		noColor = true
	}
	if f, err := chooseFormat(format, output); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		format = f
	}
	switch {
	case *referenceF:
		banner()
		printDupReference()
		return
	case showVer:
		printVersion()
		return
	case selftest:
		runSelfTest()
		return
	case demo:
		runDemo(format, output)
		return
	case path != "":
		cfg := defaultConfig(path)
		cfg.minSize = parseSize(minSize)
		if cfg.minSize < 1 {
			cfg.minSize = 1
		}
		cfg.maxSize = parseSize(maxSize)
		switch strings.ToLower(algo) {
		case "sha256", "sha1", "md5":
		default:
			errMsg("--algo must be sha256, sha1 or md5")
			os.Exit(2)
		}
		cfg.algo = algo
		cfg.workers = workers
		cfg.includeHid = hidden
		cfg.followLinks = follow
		cfg.namePat = namePat
		if ext != "" {
			cfg.exts = strings.Split(ext, ",")
		}
		if *excludeF != "" {
			cfg.excludes = splitTrim(*excludeF)
		}
		cfg.prefer = *preferF
		if *manifestOut != "" {
			m, err := buildManifest(cfg)
			if err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			if err := saveManifest(m, *manifestOut); err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			okMsg(fmt.Sprintf("saved manifest of %d files to %s", len(m.Entries), *manifestOut))
			return
		}
		if *baselineF != "" {
			old, err := loadManifest(*baselineF)
			if err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			cur, err := buildManifest(cfg)
			if err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			df := diffManifests(old, cur)
			rep := newReport(path)
			rep.Stats = append(rep.Stats,
				KV{"baseline", *baselineF},
				KV{"added", strconv.Itoa(len(df.added))},
				KV{"removed", strconv.Itoa(len(df.removed))},
				KV{"modified", strconv.Itoa(len(df.modified))},
				KV{"moved", strconv.Itoa(len(df.moved))})
			for _, p := range df.modified {
				rep.Findings = append(rep.Findings, Finding{ID: "DEDUPE-CHANGED", Title: "File content changed since baseline",
					Severity: "MEDIUM", Category: "integrity", Score: 5.0, ATTCK: []string{"T1565.001"},
					Description: "File hash differs from the recorded baseline.", Location: p})
			}
			_ = emit(rep, format, output)
			return
		}
		res, err := runScan(cfg)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if res.total == 0 {
			errMsg("nothing to compare: no file under " + path + " fits the options")
			os.Exit(1)
		}
		rep := buildReport(res)
		if *extStatsF {
			for i, s := range extensionStats(res) {
				if i >= 8 {
					break
				}
				rep.Stats = append(rep.Stats, KV{"ext:" + s.ext, fmt.Sprintf("%d files / %s", s.count, humanBytes(s.bytes))})
			}
		}
		if *dirStatsF {
			for i, s := range directoryStats(res) {
				if i >= 8 {
					break
				}
				rep.Stats = append(rep.Stats, KV{"dir:" + truncStr(s.dir, 40), humanBytes(s.wasted)})
			}
		}
		if *dupDirsF {
			rep.Stats = append(rep.Stats, KV{"duplicate_directory_sets", strconv.Itoa(len(duplicateDirectories(res)))})
		}
		if *histoF {
			rep.Stats = append(rep.Stats, sizeHistogram(allRecs(res))...)
		}
		if *verifyF {
			conf, mis := verifyGroups(res)
			rep.Stats = append(rep.Stats, KV{"byte_verified_pairs", strconv.Itoa(conf)}, KV{"hash_collisions_detected", strconv.Itoa(mis)})
			if mis > 0 {
				rep.Findings = append(rep.Findings, Finding{ID: "DEDUPE-HASH-COLLISION", Title: "Hash collision (bytes differ)",
					Severity: "CRITICAL", Category: "integrity", Score: 9.0,
					Description: fmt.Sprintf("%d file pairs shared a hash but differ byte-for-byte — do NOT treat as duplicates.", mis)})
			}
		}
		if *largestF > 0 {
			for _, f := range largestFiles(allRecs(res), *largestF) {
				rep.Stats = append(rep.Stats, KV{"large:" + truncStr(filepath.Base(f.path), 32), humanBytes(f.size)})
			}
		}
		if *emptyF {
			rep.Stats = append(rep.Stats, KV{"empty_files", strconv.Itoa(len(emptyFiles(cfg)))})
		}
		if fuzzy {
			fp := fuzzyScan(res.all, fuzzyThr)
			rep.Stats = append(rep.Stats, KV{"fuzzy_pairs", strconv.Itoa(len(fp))})
			for i, p := range fp {
				if i >= 50 {
					break
				}
				rep.Findings = append(rep.Findings, Finding{ID: "DEDUPE-FUZZY", Title: "Near-duplicate files",
					Severity: "INFO", Category: "fuzzy", Score: 0,
					Description: fmt.Sprintf("similarity %.2f (%s)", p.score, p.why),
					Evidence:    p.a.path + " ~ " + p.b.path, Location: p.a.path})
			}
		}
		if plan != "" {
			if plan != "move" && plan != "delete" && plan != "hardlink" {
				errMsg("--plan must be delete, hardlink or move")
				os.Exit(2)
			}
			if plan == "move" && moveDir == "" {
				errMsg("--plan move requires --move-dir DIR")
				os.Exit(2)
			}
			pc := planConfig{strategy: strategy, op: plan, moveDir: moveDir, prefer: cfg.prefer}
			pl := buildPlan(res, pc)
			rep.Stats = append(rep.Stats, KV{"plan_op", plan}, KV{"plan_reclaim", humanBytes(reclaimableBytes(pl))})
			if script != "" {
				if err := os.WriteFile(script, []byte(writePlanScript(pl)), 0755); err != nil {
					errMsg(err.Error())
					os.Exit(1)
				} else {
					fmt.Fprintln(os.Stderr, "wrote reviewable plan script to "+script)
				}
			}
		}
		if *listF {
			fmt.Print(listAllGroups(res))
		}
		if *groupsJSONF != "" {
			if err := os.WriteFile(*groupsJSONF, []byte(exportGroupsJSON(res)), 0644); err != nil {
				errMsg(err.Error())
			} else {
				fmt.Fprintln(os.Stderr, "wrote group JSON to "+*groupsJSONF)
			}
		}
		if *groupsCSVF != "" {
			if err := os.WriteFile(*groupsCSVF, []byte(exportGroupsCSV(res)), 0644); err != nil {
				errMsg(err.Error())
			} else {
				fmt.Fprintln(os.Stderr, "wrote group CSV to "+*groupsCSVF)
			}
		}
		for _, rc := range recommendations(res) {
			rep.Notes = append(rep.Notes, "advice: "+rc)
		}
		if err := emit(rep, format, output); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		return
	default:
		interactive()
	}
}

// ---------------------------------------------------------------------------
// Demo + self-test
// ---------------------------------------------------------------------------

func runDemo(format, output string) {
	banner()
	info("creating a synthetic directory tree with duplicate content in a temp dir")
	dir, err := os.MkdirTemp("", "odedupe-demo-")
	if err != nil {
		errMsg(err.Error())
		return
	}
	defer os.RemoveAll(dir)
	payloadA := []byte(strings.Repeat("OWL-DUPLICATE-PAYLOAD-ALPHA-", 400))
	payloadB := []byte(strings.Repeat("unique-content-beta-", 300))
	secret := []byte("-----BEGIN PRIVATE KEY-----\nMOCKKEY\n-----END PRIVATE KEY-----\n")
	files := map[string][]byte{
		"docs/report.txt":      payloadA,
		"docs/report copy.txt": payloadA,
		"backup/report.txt":    payloadA,
		"notes/beta.txt":       payloadB,
		"notes/beta (1).txt":   payloadB,
		"keys/id_rsa":          secret,
		"keys/backup/id_rsa":   secret,
		"misc/unique.bin":      []byte("singleton"),
	}
	for rel, data := range files {
		full := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(full), 0755)
		os.WriteFile(full, data, 0644)
	}
	cfg := defaultConfig(dir)
	cfg.workers = 4
	res, err := runScan(cfg)
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	okMsg(fmt.Sprintf("scanned %d files, found %d duplicate groups", res.total, len(res.groups)))
	fmt.Println()
	table([]string{"COPIES", "SIZE", "WASTED", "HASH", "KEEPER"}, topGroupsRows(res, 10))
	fmt.Println()
	pc := planConfig{strategy: "keep-oldest", op: "hardlink"}
	pl := buildPlan(res, pc)
	okMsg("example plan (hardlink) would reclaim " + humanBytes(reclaimableBytes(pl)))
	fmt.Println()
	rep := buildReport(res)
	rep.Notes = append(rep.Notes, "Demo data is synthetic and the temp tree is removed on exit.")
	showFindingsTUI(rep)
	fmt.Println()
	if output != "" || format != "txt" {
		_ = emit(rep, format, output)
	}
	okMsg("demo complete")
}
