// Package rss implements replicated secret sharing over GF(2)^64 words for
// an honest-majority threshold f among n parties.
//
// A secret is the XOR of one sub-share per f-subset T of the parties. The
// sub-share for T goes to every party outside T. Any f parties miss the
// sub-share of their own subset and learn nothing; any f+1 parties hold all
// sub-shares. With n >= 3f+1 every sub-share has n-f >= 2f+1 holders, so
// a majority of its copies is always honest.
package rss

import (
	"fmt"
	"io"
	"math/bits"
	"unsafe"
)

// Scheme describes the sharing layout for one (n, f).
type Scheme struct {
	N, F    int
	Sets    []uint32 // bitmask of each f-subset, in lexicographic order
	Holders [][]int  // Holders[t]: parties outside Sets[t]
	Held    [][]int  // Held[p]: subsets whose sub-share party p holds
	Full    uint32   // bitmask of all parties
}

// New builds the layout. It requires 1 <= f and n >= 3f+1.
func New(n, f int) (*Scheme, error) {
	if f < 1 || n < 3*f+1 || n > 31 {
		return nil, fmt.Errorf("rss: need 1 <= f and 3f+1 <= n <= 31, got n=%d f=%d", n, f)
	}
	s := &Scheme{N: n, F: f, Full: 1<<n - 1, Held: make([][]int, n)}
	for m := uint32(0); m <= s.Full; m++ {
		if bits.OnesCount32(m) == f {
			s.Sets = append(s.Sets, m)
		}
	}
	// Lexicographic by member list: sort by lowest members first.
	sortSets(s.Sets)
	for t, m := range s.Sets {
		var hs []int
		for p := 0; p < n; p++ {
			if m&(1<<p) == 0 {
				hs = append(hs, p)
				s.Held[p] = append(s.Held[p], t)
			}
		}
		s.Holders = append(s.Holders, hs)
	}
	return s, nil
}

func sortSets(a []uint32) {
	less := func(x, y uint32) bool {
		for x != 0 && y != 0 {
			lx, ly := bits.TrailingZeros32(x), bits.TrailingZeros32(y)
			if lx != ly {
				return lx < ly
			}
			x &= x - 1
			y &= y - 1
		}
		return false
	}
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && less(a[j], a[j-1]); j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// Holds reports whether party p holds the sub-share of subset t.
func (s *Scheme) Holds(p, t int) bool { return s.Sets[t]&(1<<p) == 0 }

// Members lists the parties in subset t.
func (s *Scheme) Members(t int) []int {
	var out []int
	for p := 0; p < s.N; p++ {
		if s.Sets[t]&(1<<p) != 0 {
			out = append(out, p)
		}
	}
	return out
}

// Split returns one sub-share per subset whose XOR is v.
func (s *Scheme) Split(rng io.Reader, v []uint64) ([][]uint64, error) {
	sub := make([][]uint64, len(s.Sets))
	last := append([]uint64(nil), v...)
	for t := 1; t < len(sub); t++ {
		sub[t] = make([]uint64, len(v))
		if len(v) > 0 {
			b := unsafe.Slice((*byte)(unsafe.Pointer(&sub[t][0])), 8*len(v))
			if _, err := io.ReadFull(rng, b); err != nil {
				return nil, err
			}
		}
		for i := range last {
			last[i] ^= sub[t][i]
		}
	}
	sub[0] = last
	return sub, nil
}

// Combine XORs all sub-shares back into the secret.
func Combine(sub [][]uint64) []uint64 {
	out := make([]uint64, len(sub[0]))
	for _, w := range sub {
		for i := range out {
			out[i] ^= w[i]
		}
	}
	return out
}
