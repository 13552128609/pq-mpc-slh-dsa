package mpc

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/bits"
	"slices"
	"unsafe"
)

// Multiplication z = x AND y on RSS shares.
//
// x AND y is the XOR of the cross terms x_U & y_V over all pairs of
// subsets. A term with U == V is computed locally by every holder of U and
// added to z_U. A term with U != V can be computed by every node outside
// U ∪ V (at least n-2f >= f+1 of them). Terms are grouped by a pair of such
// nodes (s, c): the sender s and the checker c both compute the group's
// XOR g. The message g ⊕ masks is re-shared into one sub-share T* (a subset
// containing s but not c), hidden by PRSS masks from every subset that
// avoids both s and c; holders of those subsets add the masks locally.
//
// s sends the message to the holders of T*, and c sends the same message
// (in a deployment, a hash of it). Any difference is a dispute between s
// and c, at least one of whom is malicious, so both can be made to publish
// the inputs they share; everyone recomputes the message and blames
// whichever party's signed message is wrong. The correct value is then
// used, so the computation goes on: misbehaviour cannot stop it.

type pairTask struct {
	s, c   int // sender and checker (c = -1 once too few nodes remain)
	terms  [][2]int
	masks  []int // subsets whose PRSS masks hide the message
	tstar  int   // subset that receives the message
	recips []int // active holders of tstar other than c
}

type multPlan struct{ pairs []pairTask }

func (e *Engine) buildPlan() *multPlan {
	s := e.S
	var am uint32
	for p, a := range e.Active {
		if a {
			am |= 1 << p
		}
	}
	pl := &multPlan{}
	find := func(set uint32) int {
		for i, pt := range pl.pairs {
			pm := uint32(1) << pt.s
			if pt.c >= 0 {
				pm |= 1 << pt.c
			}
			if set&pm == pm && (pt.c >= 0) == (bits.OnesCount32(set) >= 2) {
				return i
			}
		}
		return -1
	}
	for u := range s.Sets {
		for v := range s.Sets {
			if u == v {
				continue
			}
			set := s.Full &^ (s.Sets[u] | s.Sets[v]) & am
			i := find(set)
			if i < 0 {
				pt := pairTask{s: bits.TrailingZeros32(set), c: -1}
				if rest := set &^ (1 << pt.s); rest != 0 {
					pt.c = bits.TrailingZeros32(rest)
				}
				pl.pairs = append(pl.pairs, pt)
				i = len(pl.pairs) - 1
			}
			pl.pairs[i].terms = append(pl.pairs[i].terms, [2]int{u, v})
		}
	}
	for i := range pl.pairs {
		pt := &pl.pairs[i]
		pm := uint32(1) << pt.s
		if pt.c >= 0 {
			pm |= 1 << pt.c
		}
		pt.tstar = -1
		for t, m := range s.Sets {
			if m&pm == 0 {
				pt.masks = append(pt.masks, t)
			}
			if pt.tstar < 0 && m&(1<<pt.s) != 0 && (pt.c < 0 || m&(1<<pt.c) == 0) {
				pt.tstar = t
			}
		}
		for _, h := range e.activeHolders(pt.tstar) {
			if h != pt.c {
				pt.recips = append(pt.recips, h)
			}
		}
	}
	return pl
}

// prg fills out with the PRSS mask of subset t for one message.
func (e *Engine) prg(t int, gate uint64, pair int, out []uint64) {
	h := sha3.NewSHAKE128()
	h.Write(e.keys[t][:])
	var ctx [16]byte
	binary.LittleEndian.PutUint64(ctx[:], gate)
	binary.LittleEndian.PutUint64(ctx[8:], uint64(pair))
	h.Write(ctx[:])
	if len(out) > 0 {
		h.Read(unsafe.Slice((*byte)(unsafe.Pointer(&out[0])), 8*len(out)))
	}
}

// groupValue is what party p computes for a pair's terms from its own copies.
func groupValue(pt *pairTask, p int, x, y Vec, out []uint64) {
	clear(out)
	for _, tm := range pt.terms {
		xu, yv := x.Sh[p][tm[0]], y.Sh[p][tm[1]]
		for k := range out {
			out[k] ^= xu[k] & yv[k]
		}
	}
}

func (e *Engine) majorityCopy(v Vec, t int) []uint64 {
	var cs [][]uint64
	for _, p := range e.activeHolders(t) {
		cs = append(cs, v.Sh[p][t])
	}
	w, _ := majority(cs)
	return w
}

// And returns a new sharing of x AND y.
func (e *Engine) And(x, y Vec) Vec {
	z := e.Alloc(x.Len)
	e.AndInto(z, x, y)
	return z
}

// AndInto writes x AND y into z.
func (e *Engine) AndInto(z, x, y Vec) {
	e.checkFaults()
	if e.plan == nil {
		e.plan = e.buildPlan()
	}
	pl := e.plan
	e.gate++
	gate := e.gate
	n := x.Len
	e.Stats.ANDGates += 64 * uint64(n)
	e.Stats.ANDLayers++

	// Masks, then the sender's and checker's messages, all in parallel.
	masks := make([][][]uint64, len(pl.pairs))
	type job struct{ pair, k int }
	var jobs []job
	for i := range pl.pairs {
		masks[i] = make([][]uint64, len(pl.pairs[i].masks))
		for k := range pl.pairs[i].masks {
			jobs = append(jobs, job{i, k})
		}
	}
	e.par(len(jobs), func(j int) {
		i, k := jobs[j].pair, jobs[j].k
		masks[i][k] = make([]uint64, n)
		e.prg(pl.pairs[i].masks[k], gate, i, masks[i][k])
	})
	vals := make([][2][]uint64, len(pl.pairs))
	e.par(2*len(pl.pairs), func(j int) {
		i, who := j/2, j%2
		pt := &pl.pairs[i]
		p := pt.s
		if who == 1 {
			if pt.c < 0 {
				return
			}
			p = pt.c
		}
		v := make([]uint64, n)
		groupValue(pt, p, x, y, v)
		for _, m := range masks[i] {
			for k := range v {
				v[k] ^= m[k]
			}
		}
		if e.has(p, FaultMult) {
			v[0] ^= 1
		}
		vals[i][who] = v
	})

	// Compare, resolve disputes, and fix each pair's message.
	msg := make([][]uint64, len(pl.pairs))
	for i := range pl.pairs {
		pt := &pl.pairs[i]
		vs, vc := vals[i][0], vals[i][1]
		senders := uint64(1)
		if pt.c >= 0 {
			senders = 2
		}
		e.Stats.MultWords += senders * uint64(len(pt.recips)) * uint64(n)
		msg[i] = vs
		if pt.c >= 0 && !slices.Equal(vs, vc) {
			msg[i] = e.resolveMult(pt, gate, x, y, masks[i], vs, vc)
			continue
		}
		for _, r := range pt.recips {
			if e.Active[r] && e.has(r, FaultComplain) && !e.complained[r] {
				e.complained[r] = true
				e.Stats.Disputes++
				e.Blame(r, fmt.Sprintf("multiplication gate %d", gate),
					"false complaint: the sender's and checker's signed messages agree")
			}
		}
	}

	// Each holder assembles its sub-shares of z.
	add := make([][][]uint64, len(e.S.Sets))
	for i := range pl.pairs {
		pt := &pl.pairs[i]
		for k, t := range pt.masks {
			add[t] = append(add[t], masks[i][k])
		}
		add[pt.tstar] = append(add[pt.tstar], msg[i])
	}
	refs := e.shares()
	e.par(len(refs), func(j int) {
		p, t := refs[j].p, refs[j].t
		d, xs, ys := z.Sh[p][t], x.Sh[p][t], y.Sh[p][t]
		for k := range d {
			d[k] = xs[k] & ys[k]
		}
		for _, a := range add[t] {
			for k := range d {
				d[k] ^= a[k]
			}
		}
	})
}

// resolveMult settles a dispute between sender and checker. Both hold all
// input sub-shares of the message and all its mask keys, and at least one
// of them is malicious (honest parties compute identical messages), so
// publishing those inputs reveals nothing the adversary lacks. The inputs
// are taken from the majority of their holders; everyone recomputes the
// message and blames each party whose signed message differs.
func (e *Engine) resolveMult(pt *pairTask, gate uint64, x, y Vec, masks [][]uint64, vs, vc []uint64) []uint64 {
	e.Stats.Disputes++
	n := x.Len
	correct := make([]uint64, n)
	for _, tm := range pt.terms {
		xu, yv := e.majorityCopy(x, tm[0]), e.majorityCopy(y, tm[1])
		for k := range correct {
			correct[k] ^= xu[k] & yv[k]
		}
	}
	for _, m := range masks {
		for k := range correct {
			correct[k] ^= m[k]
		}
	}
	phase := fmt.Sprintf("multiplication gate %d", gate)
	if !slices.Equal(vs, correct) {
		e.Blame(pt.s, phase, fmt.Sprintf("signed message to sub-share %d differs from the value recomputed from published inputs", pt.tstar))
	}
	if !slices.Equal(vc, correct) {
		e.Blame(pt.c, phase, fmt.Sprintf("signed check message for sub-share %d differs from the value recomputed from published inputs", pt.tstar))
	}
	return correct
}
