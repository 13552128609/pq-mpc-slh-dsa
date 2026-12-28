package mpc

import (
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
)

// ErrDealerBlamed is returned by Deal when the dealer was caught sending
// inconsistent sub-shares.
var ErrDealerBlamed = errors.New("mpc: dealer blamed")

func flipped(w []uint64) []uint64 {
	c := append([]uint64(nil), w...)
	if len(c) > 0 {
		c[0] ^= 1
	}
	return c
}

// Deal secret-shares the dealer's value among the active nodes with
// verifiable distribution. The dealer is a node or the Coordinator.
//
// Every holder of a sub-share broadcasts a hash of the copy it received.
// If the hashes disagree, the dealer must publish that sub-share and the
// signed messages decide who lied: a dealer that signed different copies to
// different holders is blamed; otherwise the complaining holder is.
// Publishing the sub-share leaks nothing new: either the complainer is
// honest (so the dealer is the cheater and its contribution is void), or
// the complainer is malicious and already holds that sub-share.
func (e *Engine) Deal(dealer int, value []uint64, tag string) (Vec, error) {
	e.checkFaults()
	sub, err := e.S.Split(rand.Reader, value)
	if err != nil {
		return Vec{}, err
	}
	v := Vec{Len: len(value), Sh: make([][][]uint64, e.S.N)}
	for p := range v.Sh {
		v.Sh[p] = make([][]uint64, len(e.S.Sets))
	}
	for t := range e.S.Sets {
		hs := e.activeHolders(t)
		for i, h := range hs {
			msg := append([]uint64(nil), sub[t]...)
			if e.has(dealer, FaultDeal) && t == 0 && i == 0 {
				msg = flipped(msg) // inconsistent copy to one holder
			}
			v.Sh[h][t] = msg
			e.Stats.DealWords += uint64(len(msg))
		}
	}
	// Verification: holders compare hashes of their copies (compared
	// directly here) and may complain.
	for t := range e.S.Sets {
		hs := e.activeHolders(t)
		copies := make([][]uint64, len(hs))
		for i, h := range hs {
			copies[i] = v.Sh[h][t]
		}
		consistent := true
		for i := range copies {
			if !slices.Equal(copies[i], copies[0]) {
				consistent = false
			}
		}
		if !consistent {
			// The signed messages show the dealer sent conflicting copies.
			e.Stats.Disputes++
			e.Blame(dealer, "deal "+tag,
				fmt.Sprintf("signed conflicting copies of sub-share %d to different holders", t))
			return Vec{}, ErrDealerBlamed
		}
		for _, h := range hs {
			if e.has(h, FaultComplain) && !e.complained[h] && h != dealer {
				e.complained[h] = true
				e.Stats.Disputes++
				// The dealer publishes sub-share t; h's own signed receipt
				// matches it, so the complaint is false.
				e.Blame(h, "deal "+tag,
					fmt.Sprintf("false complaint about sub-share %d: the dealer's signed copy matches the published one", t))
			}
		}
	}
	return v, nil
}

// Open reveals a shared vector to everyone. Every active holder posts its
// copy of every sub-share on the board; the majority copy wins, and any
// holder whose signed post differs is blamed. With n >= 3f+1 the opening
// always succeeds, so a liar cannot stop it.
func (e *Engine) Open(v Vec, tag string) []uint64 {
	e.checkFaults()
	out := make([]uint64, v.Len)
	var liars []int
	for t := range e.S.Sets {
		hs := e.activeHolders(t)
		copies := make([][]uint64, len(hs))
		for i, h := range hs {
			copies[i] = v.Sh[h][t]
			if e.has(h, FaultOpen) {
				copies[i] = flipped(copies[i])
			}
			e.Stats.OpenWords += uint64(v.Len)
		}
		win, losers := majority(copies)
		for k := range out {
			out[k] ^= win[k]
		}
		for _, i := range losers {
			if !slices.Contains(liars, hs[i]) {
				liars = append(liars, hs[i])
			}
		}
	}
	for _, p := range liars {
		e.Stats.Disputes++
		e.Blame(p, "open "+tag, "posted a copy that differs from the honest majority of holders")
	}
	return out
}
