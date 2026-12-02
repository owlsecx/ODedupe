package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"ODedupe finds duplicate files. Files are compared by size first, then by a quick hash of the first bytes, then by a full hash (sha256 by default), so large trees are scanned fast and only real copies are reported. It shows how much space you can reclaim, where the waste is (folders, file types, sizes, ages), finds whole duplicated directories and near-duplicates with similar names and sizes.",
	"ODedupe is read-only. It never deletes, moves or links anything. Clean-up is only planned: you get a preview or a shell script that you review and run yourself.",
}

var owlHelpFlow = []string{
	"Type the number of an option (1 or 01) and press Enter. Always start with [01] Scan a directory. Every other option works on the result of that scan. [H] opens this help, [0] or q quits.",
	"Sizes can be written as 512, 4K, 1.5M, 2G or 1T.",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Scan a directory: enter the folder to scan, a minimum file size (blank = 1 byte), the hash (sha256 / sha1 / md5, blank = sha256) and names to skip as a comma list (e.g. node_modules,.git,*.tmp). Prints a summary of duplicate groups and reclaimable space."},
	{"02", "Fuzzy near-duplicate scan: enter a similarity threshold from 0 to 1 (blank = 0.75). Lists pairs of files with similar names and sizes that are not exact copies, such as report.pdf and report (1).pdf."},
	{"03", "Top waste groups: the duplicate groups that waste the most space."},
	{"04", "Build action plan (dry-run): choose delete, hardlink or move and which copy to keep (keep-oldest / keep-newest / keep-shortest-path). Shows what would happen; nothing is changed."},
	{"05", "Write reviewable plan script: choose the operation and a file name for the script (e.g. plan.sh). Every command in it re-checks with cmp that the files are still identical. Read it before you run it."},
	{"06", "Export last report: choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
	{"07", "Extension statistics: duplicate space per file type (jpg, mp4, zip ...)."},
	{"08", "Directory hot-spots: the folders that hold the most duplicate data."},
	{"09", "Duplicate directories: whole folders whose contents are identical."},
	{"10", "Size histogram: how many duplicates fall into each size range."},
	{"11", "Byte-exact verify: compares the duplicates byte by byte to rule out hash collisions."},
	{"12", "List all groups: every group, showing the copy that is kept and its duplicates."},
	{"13", "Age analysis: how old the duplicate copies are (modification-time spread)."},
	{"14", "Health card: an overall grade, reclaimable bytes and waste by file kind."},
	{"15", "File-type reference & advice: which file types are usually duplicated and how to handle them."},
	{"16", "Self-test: runs the built-in correctness checks."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "hardlink keeps every path working but stores the data once. It is the safest way to reclaim space on the same disk."},
	{"*", "On the command line, --prefer PREFIX always keeps the copy under a folder you choose, e.g. --prefer /data/originals."},
	{"*", "--manifest FILE saves a snapshot and --baseline FILE later shows what changed since then."},
}

func owlHelpCLI() { usage() }
