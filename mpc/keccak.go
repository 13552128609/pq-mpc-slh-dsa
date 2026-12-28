package mpc

import "math/bits"

// Keccak-f[1600] on shared states. Every step but chi is linear over GF(2)
// and runs locally on each share copy; chi needs one AND per lane, done for
// all 25 lanes of the whole batch in a single multiplication round.
//
// A state holding b instances is a Vec of 25*b words, lane-major: lane
// i = x + 5y of instance j is word i*b + j.

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
	0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
	0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRot = [25]int{0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14}

// keccakPi[i] is the lane that lane i moves to: B[y, 2x+3y] = rot(A[x, y]).
var keccakPi = func() (p [25]int) {
	for x := 0; x < 5; x++ {
		for y := 0; y < 5; y++ {
			p[x+5*y] = y + 5*((2*x+3*y)%5)
		}
	}
	return
}()

// KeccakF applies Keccak-f[1600] to b shared instances in place. With
// outOnly, the last round computes only lanes 0 and 1, which is all an
// n=16 output needs.
func (e *Engine) KeccakF(st Vec, b int, outOnly bool) {
	bst := e.Alloc(25 * b)
	xs, ys, zs := e.Alloc(25*b), e.Alloc(25*b), e.Alloc(25*b)
	scratch := e.Alloc(10 * b)
	rc := make([]uint64, b)
	for r := 0; r < 24; r++ {
		last := outOnly && r == 23
		refs := e.shares()
		e.par(len(refs), func(i int) {
			p, t := refs[i].p, refs[i].t
			w, o, sc := st.Sh[p][t], bst.Sh[p][t], scratch.Sh[p][t]
			c, d := sc[:5*b], sc[5*b:]
			for x := 0; x < 5; x++ {
				cx := c[x*b : (x+1)*b]
				copy(cx, w[x*b:(x+1)*b])
				for y := 1; y < 5; y++ {
					l := w[(x+5*y)*b : (x+5*y+1)*b]
					for k := range cx {
						cx[k] ^= l[k]
					}
				}
			}
			for x := 0; x < 5; x++ {
				dx, cm, cp := d[x*b:(x+1)*b], c[((x+4)%5)*b:], c[((x+1)%5)*b:]
				for k := range dx {
					dx[k] = cm[k] ^ bits.RotateLeft64(cp[k], 1)
				}
			}
			for i := 0; i < 25; i++ {
				src, dx, dst := w[i*b:(i+1)*b], d[(i%5)*b:], o[keccakPi[i]*b:]
				rot := keccakRot[i]
				for k := range src {
					dst[k] = bits.RotateLeft64(src[k]^dx[k], rot)
				}
			}
			// Gather the chi operands: X = B[x+1, y], Y = B[x+2, y].
			xv, yv := xs.Sh[p][t], ys.Sh[p][t]
			if last {
				copy(xv[0:b], o[1*b:2*b])
				copy(xv[b:2*b], o[2*b:3*b])
				copy(yv[0:b], o[2*b:3*b])
				copy(yv[b:2*b], o[3*b:4*b])
				return
			}
			for i := 0; i < 25; i++ {
				x, y := i%5, i/5
				copy(xv[i*b:(i+1)*b], o[((x+1)%5+5*y)*b:])
				copy(yv[i*b:(i+1)*b], o[((x+2)%5+5*y)*b:])
			}
		})
		lanes := 25
		if last {
			lanes = 2
		}
		e.AndInto(zs.Sub(0, lanes*b), xs.Sub(0, lanes*b), ys.Sub(0, lanes*b))
		// chi: A = B ^ (~B[x+1] & B[x+2]) = B ^ Y ^ (X & Y).
		refs = e.shares()
		e.par(len(refs), func(i int) {
			p, t := refs[i].p, refs[i].t
			w, o, yv, zv := st.Sh[p][t], bst.Sh[p][t], ys.Sh[p][t], zs.Sh[p][t]
			for k := 0; k < lanes*b; k++ {
				w[k] = o[k] ^ yv[k] ^ zv[k]
			}
		})
		for k := range rc {
			rc[k] = keccakRC[r]
		}
		e.XorPublic(st.Sub(0, b), rc)
	}
}

// W2 is a batch of B shared 128-bit values: words [0, B) hold the low
// lanes and words [B, 2B) the high lanes.
type W2 struct {
	V Vec
	B int
}

// Shake256 evaluates SHAKE256(pub || sec)[:16] for B instances, where pub
// is 48 public bytes (PK.seed || ADRS, as six lanes) and sec 16 secret
// bytes. This is the shape of every F and PRF call in SLH-DSA-SHAKE-128f.
func (e *Engine) Shake256(pub [][6]uint64, sec W2) W2 {
	b := len(pub)
	st := e.Alloc(25 * b)
	pw := make([]uint64, 9*b+8*b)
	for j, l := range pub {
		for i := 0; i < 6; i++ {
			pw[i*b+j] = l[i]
		}
		pw[8*b+j] = 0x1f        // SHAKE domain bits at byte 64
		pw[16*b+j] = 0x80 << 56 // final padding bit at byte 135
	}
	e.XorPublic(st.Sub(0, 17*b), pw)
	refs := e.shares()
	e.par(len(refs), func(i int) {
		p, t := refs[i].p, refs[i].t
		copy(st.Sh[p][t][6*b:8*b], sec.V.Sh[p][t][:2*b])
	})
	e.KeccakF(st, b, true)
	return W2{st.Sub(0, 2*b), b}
}

// Broadcast repeats one shared 128-bit value (a 2-word Vec) b times.
func (e *Engine) Broadcast(v Vec, b int) W2 {
	return W2{e.Map(2*b, []Vec{v}, func(d []uint64, s [][]uint64) {
		for k := 0; k < b; k++ {
			d[k], d[b+k] = s[0][0], s[0][1]
		}
	}), b}
}

// Slice copies values [lo, hi) of w.
func (e *Engine) Slice(w W2, lo, hi int) W2 {
	idx := make([]int, hi-lo)
	for i := range idx {
		idx[i] = lo + i
	}
	return e.Gather(w, idx)
}

// Gather copies the values of w at idx.
func (e *Engine) Gather(w W2, idx []int) W2 {
	return e.Pick([]W2{w}, func() [][2]int {
		p := make([][2]int, len(idx))
		for i, j := range idx {
			p[i] = [2]int{0, j}
		}
		return p
	}())
}

// Pick builds a batch from (source, index) pairs.
func (e *Engine) Pick(srcs []W2, picks [][2]int) W2 {
	b := len(picks)
	vs := make([]Vec, len(srcs))
	for i := range srcs {
		vs[i] = srcs[i].V
	}
	return W2{e.Map(2*b, vs, func(d []uint64, s [][]uint64) {
		for k, pk := range picks {
			sb := srcs[pk[0]].B
			d[k], d[b+k] = s[pk[0]][pk[1]], s[pk[0]][sb+pk[1]]
		}
	}), b}
}
