package mpc

import "testing"

// The Turán plan uses the minimum number of pairs and sends each message
// to the holders of T* other than s and c only.
func TestPlanSize(t *testing.T) {
	for _, c := range []struct{ n, f, pairs, recips int }{{4, 1, 6, 1}, {7, 2, 9, 3}} {
		e := newEngine(t, c.n, c.f, nil)
		pl := e.buildPlan()
		if len(pl.pairs) != c.pairs {
			t.Fatalf("n=%d: %d pairs, want %d", c.n, len(pl.pairs), c.pairs)
		}
		for _, pt := range pl.pairs {
			if len(pt.recips) != c.recips {
				t.Fatalf("n=%d: pair %d-%d has %d recipients, want %d", c.n, pt.s, pt.c, len(pt.recips), c.recips)
			}
			if !e.S.Holds(pt.s, pt.tstar) || !e.S.Holds(pt.c, pt.tstar) {
				t.Fatalf("n=%d: T* not held by both s and c", c.n)
			}
		}
	}
}
