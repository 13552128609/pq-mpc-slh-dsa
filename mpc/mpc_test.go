package mpc

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/wanchain/pq-mpc-slh-dsa/rss"
)

func newEngine(t *testing.T, n, f int, faults map[int]Fault) *Engine {
	s, err := rss.New(n, f)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(s, faults)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func randWords(n int) []uint64 {
	b := make([]byte, 8*n)
	rand.Read(b)
	w := make([]uint64, n)
	for i := range w {
		w[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return w
}

func TestAndOpen(t *testing.T) {
	for _, c := range [][2]int{{4, 1}, {7, 2}} {
		e := newEngine(t, c[0], c[1], nil)
		a, b := randWords(100), randWords(100)
		va, _ := e.Deal(0, a, "a")
		vb, _ := e.Deal(1, b, "b")
		got := e.Open(e.And(va, vb), "z")
		for i := range got {
			if got[i] != a[i]&b[i] {
				t.Fatalf("n=%d: AND wrong at %d", c[0], i)
			}
		}
		if len(e.Blames) != 0 {
			t.Fatalf("unexpected blames: %v", e.Blames)
		}
	}
}

func shakeRef(pub [6]uint64, sec [2]uint64) [2]uint64 {
	in := make([]byte, 64)
	for i, l := range pub {
		binary.LittleEndian.PutUint64(in[8*i:], l)
	}
	binary.LittleEndian.PutUint64(in[48:], sec[0])
	binary.LittleEndian.PutUint64(in[56:], sec[1])
	out := sha3.SumSHAKE256(in, 16)
	return [2]uint64{binary.LittleEndian.Uint64(out), binary.LittleEndian.Uint64(out[8:])}
}

func TestShake256(t *testing.T) {
	for _, c := range [][2]int{{4, 1}, {7, 2}} {
		e := newEngine(t, c[0], c[1], nil)
		const b = 5
		pub := make([][6]uint64, b)
		secs := make([][2]uint64, b)
		sw := make([]uint64, 2*b)
		for j := range pub {
			copy(pub[j][:], randWords(6))
			copy(secs[j][:], randWords(2))
			sw[j], sw[b+j] = secs[j][0], secs[j][1]
		}
		sv, _ := e.Deal(2, sw, "sec")
		out := e.Open(e.Shake256(pub, W2{sv, b}).V, "out")
		for j := range pub {
			want := shakeRef(pub[j], secs[j])
			if out[j] != want[0] || out[b+j] != want[1] {
				t.Fatalf("n=%d: instance %d mismatch", c[0], j)
			}
		}
	}
}

// Each kind of misbehaviour must be caught, pinned on the right node, and
// must not change the result.
func TestFaultsIdentified(t *testing.T) {
	cases := []struct {
		name  string
		f     Fault
		phase string
	}{
		{"open", FaultOpen, "open"},
		{"mult", FaultMult, "multiplication"},
		{"complain", FaultComplain, "deal"},
	}
	for _, c := range cases {
		e := newEngine(t, 7, 2, map[int]Fault{3: c.f})
		a, b := randWords(40), randWords(40)
		va, _ := e.Deal(0, a, "a")
		vb, _ := e.Deal(1, b, "b")
		got := e.Open(e.And(va, vb), "z")
		for i := range got {
			if got[i] != a[i]&b[i] {
				t.Fatalf("%s: result corrupted", c.name)
			}
		}
		if len(e.Blames) != 1 || e.Blames[0].Party != 3 {
			t.Fatalf("%s: blames = %v", c.name, e.Blames)
		}
		if !slices.Contains(e.Eliminated(), 3) {
			t.Fatalf("%s: node 3 not eliminated", c.name)
		}
	}

	e := newEngine(t, 4, 1, map[int]Fault{2: FaultDeal})
	if _, err := e.Deal(2, randWords(4), "x"); err != ErrDealerBlamed {
		t.Fatalf("inconsistent dealer not caught: %v", err)
	}
	if len(e.Blames) != 1 || e.Blames[0].Party != 2 {
		t.Fatalf("deal blames = %v", e.Blames)
	}
}
