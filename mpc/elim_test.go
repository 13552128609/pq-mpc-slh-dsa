package mpc

import "testing"

// After f nodes are eliminated the remaining honest holders must stay
// consistent through a long computation, and nobody else may be blamed.
func TestEliminatedNodesConsistent(t *testing.T) {
	e := newEngine(t, 7, 2, map[int]Fault{2: FaultMult, 5: FaultOpen})
	va, _ := e.Deal(0, randWords(8), "a")
	vb, _ := e.Deal(1, randWords(8), "b")
	e.Open(e.And(va, vb), "z")
	const b = 300
	pub := make([][6]uint64, b)
	secs := make([][2]uint64, b)
	sw := make([]uint64, 2*b)
	for j := range pub {
		copy(pub[j][:], randWords(6))
		copy(secs[j][:], randWords(2))
		sw[j], sw[b+j] = secs[j][0], secs[j][1]
	}
	sv, _ := e.Deal(0, sw, "sec")
	x := W2{sv, b}
	for r := 0; r < 2; r++ {
		x = e.Shake256(pub, x)
		for tt := range e.S.Sets {
			hs := e.activeHolders(tt)
			for _, h := range hs[1:] {
				for k, w := range x.V.Sh[h][tt] {
					if w != x.V.Sh[hs[0]][tt][k] {
						t.Fatalf("round %d: sub-share %d diverges between holders %d and %d at word %d", r, tt, hs[0], h, k)
					}
				}
			}
		}
		if len(e.Blames) != 2 {
			t.Fatalf("unexpected blames %v", e.Blames)
		}
	}
}
