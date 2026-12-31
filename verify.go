package main

import (
	"io"
	"os"
)

// ---------------------------------------------------------------------------
// Byte-exact verification (defends against hash collisions)
// ---------------------------------------------------------------------------

func bytesEqual(p1, p2 string) (bool, error) {
	f1, err := os.Open(p1)
	if err != nil {
		return false, err
	}
	defer f1.Close()
	f2, err := os.Open(p2)
	if err != nil {
		return false, err
	}
	defer f2.Close()
	b1 := make([]byte, 65536)
	b2 := make([]byte, 65536)
	for {
		// ReadFull keeps both files in lock-step; plain Read may return short
		// counts that differ between files and fake a mismatch.
		n1, e1 := io.ReadFull(f1, b1)
		n2, e2 := io.ReadFull(f2, b2)
		if e1 == io.ErrUnexpectedEOF {
			e1 = io.EOF
		}
		if e2 == io.ErrUnexpectedEOF {
			e2 = io.EOF
		}
		if n1 != n2 {
			return false, nil
		}
		if !byteSliceEq(b1[:n1], b2[:n2]) {
			return false, nil
		}
		if e1 == io.EOF && e2 == io.EOF {
			return true, nil
		}
		if (e1 == io.EOF) != (e2 == io.EOF) {
			return false, nil
		}
		if e1 != nil && e1 != io.EOF {
			return false, e1
		}
		if e2 != nil && e2 != io.EOF {
			return false, e2
		}
	}
}

func byteSliceEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func verifyGroups(res *scanResult) (confirmed, mismatched int) {
	for _, g := range res.groups {
		keeper := g.files[0].path
		for _, f := range g.files[1:] {
			eq, err := bytesEqual(keeper, f.path)
			if err != nil {
				continue
			}
			if eq {
				confirmed++
			} else {
				mismatched++
			}
		}
	}
	return
}
