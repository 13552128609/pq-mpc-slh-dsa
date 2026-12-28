package rss

import (
	"crypto/rand"
	"slices"
	"testing"
)

func TestLayout(t *testing.T) {
	for _, c := range [][2]int{{4, 1}, {7, 2}, {10, 3}} {
		s, err := New(c[0], c[1])
		if err != nil {
			t.Fatal(err)
		}
		for ti := range s.Sets {
			if len(s.Holders[ti]) != s.N-s.F {
				t.Fatalf("n=%d: subset %d has %d holders", s.N, ti, len(s.Holders[ti]))
			}
		}
		// Every f-coalition misses exactly the sub-share of its own subset.
		for ti, m := range s.Sets {
			for tj := range s.Sets {
				holdsSome := false
				for _, p := range s.Members(ti) {
					if s.Holds(p, tj) {
						holdsSome = true
					}
				}
				if holdsSome == (tj == ti) {
					t.Fatalf("coalition %b vs subset %d", m, tj)
				}
			}
		}
	}
	if _, err := New(6, 2); err == nil {
		t.Fatal("n=6 f=2 must be rejected")
	}
}

func TestSplitCombine(t *testing.T) {
	s, _ := New(7, 2)
	v := []uint64{1, 2, 0xdeadbeef}
	sub, err := s.Split(rand.Reader, v)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(Combine(sub), v) {
		t.Fatal("combine")
	}
}
