package server

import (
	"cmp"
	"slices"
)

// facets turns counts into a list, biggest first, "-" (unknown) last.
func facets(m map[string]int) []facet {
	out := make([]facet, 0, len(m))
	for v, n := range m {
		out = append(out, facet{v, n})
	}
	slices.SortFunc(out, func(a, b facet) int {
		if (a.Value == "-") != (b.Value == "-") {
			if a.Value == "-" {
				return 1
			}
			return -1
		}
		if c := cmp.Compare(b.N, a.N); c != 0 {
			return c
		}
		return cmp.Compare(a.Value, b.Value)
	})
	return out
}

// sortProblems puts the biggest problems first.
func sortProblems(ps []problem) {
	slices.SortFunc(ps, func(a, b problem) int {
		if c := cmp.Compare(b.N, a.N); c != 0 {
			return c
		}
		return cmp.Compare(a.Kind, b.Kind)
	})
}
