package inventory

import (
	"strconv"
	"strings"
)

// CompareVersions compares dotted versions numerically ("1.4.10" > "1.4.9");
// "" is the lowest. Non-numeric suffixes ("1.4.3-beta") are ignored.
func CompareVersions(a, b string) int {
	return compareParts(versionParts(a), versionParts(b), -1)
}

// CompareMinor compares only major.minor ("1.4.3" == "1.4.0").
func CompareMinor(a, b string) int {
	return compareParts(versionParts(a), versionParts(b), 2)
}

func versionParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" {
		return nil
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		n, _ := strconv.Atoi(p[:end])
		out = append(out, n)
		if end < len(p) {
			break
		}
	}
	return out
}

func compareParts(a, b []int, limit int) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return -1
	case len(b) == 0:
		return 1
	}
	n := max(len(a), len(b))
	if limit > 0 {
		n = min(n, limit)
	}
	for i := range n {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
