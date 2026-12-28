package tss

import (
	"errors"
	"fmt"
	"time"

	"github.com/wanchain/pq-mpc-slh-dsa/mpc"
	"github.com/wanchain/pq-mpc-slh-dsa/slh"
)

type layerMode int

const (
	modeCached  layerMode = iota // XMSS signature already in the cache
	modePartial                  // tree public keys cached: compute only the signing leaf
	modeFull                     // compute all 8 leaves of the tree
)

// Sign produces a standard SLH-DSA-SHAKE-128f signature on msg under the
// context ctx (FIPS 205 pure signing). C starts the session; the nodes run
// the MPC; secrets are opened only in the final round.
func (s *System) Sign(msg, ctx []byte) (sig []byte, rep *Report, err error) {
	defer s.recoverFaults(&rep, &err)
	start := time.Now()
	e, pk := s.E, &s.Key.PKSeed
	before, nb := e.Stats, len(e.Blames)
	rep = &Report{}
	done := func(sig []byte, err error) ([]byte, *Report, error) {
		rep.Stats, rep.Duration = e.Stats.Sub(before), time.Since(start)
		rep.Blames = append([]mpc.Blame(nil), e.Blames[nb:]...)
		return sig, rep, err
	}
	mp := slh.MsgPrime(msg, ctx)

	// 1. Joint randomizer and the public digest.
	r, err := s.coinToss("R", mp)
	if err != nil {
		return done(nil, err)
	}
	if s.testR != nil {
		r = *s.testR
	}
	digest := slh.HMsg(&r, pk, &s.Key.PKRoot, mp)
	md, idxTree, idxLeaf := slh.ParseDigest(&digest)
	fidx := slh.ForsIndices(md)
	trees, leaves := slh.LayerPath(idxTree, idxLeaf)

	// 2. C inputs s_C; SK.seed exists only as shares.
	scv, err := s.inputSC()
	if err != nil {
		return done(nil, err)
	}
	sk := e.Xor(scv, s.sN)

	// 3. Plan the hypertree layers against the cache.
	var jobs []chainJob
	var keep []int
	modes := make([]layerMode, slh.D)
	first := make([]int, slh.D) // index of the layer's first chain job
	keepAt := make([]int, slh.D)
	for l := uint32(0); l < slh.D; l++ {
		_, haveSig := s.cache.sigs[cacheSig{l, trees[l], leaves[l]}]
		_, haveTree := s.cache.trees[cacheTree{l, trees[l]}]
		first[l], keepAt[l] = len(jobs), len(keep)
		switch {
		case haveSig:
			modes[l] = modeCached
		case haveTree:
			modes[l] = modePartial
			for c := uint32(0); c < slh.Len; c++ {
				keep = append(keep, len(jobs))
				jobs = append(jobs, chainJob{l, trees[l], leaves[l], c})
			}
		default:
			modes[l] = modeFull
			for kp := uint32(0); kp < slh.Leaves; kp++ {
				for c := uint32(0); c < slh.Len; c++ {
					if kp == leaves[l] {
						keep = append(keep, len(jobs))
					}
					jobs = append(jobs, chainJob{l, trees[l], kp, c})
				}
			}
		}
		rep.Layers[modes[l]]++
	}

	// 4. All secret-input hashes in MPC.
	run, err := s.runHashes(sk, &forsJob{idxTree, idxLeaf}, jobs, keep)
	if err != nil {
		return done(nil, err)
	}

	// 5. Public computation on the opened values.
	_, pkFors := slh.ForsTrees(pk, idxTree, idxLeaf, run.forsLeaves, fidx)
	roots := make([]slh.Node, slh.D)
	auths := make([][slh.HP]slh.Node, slh.D)
	for l := uint32(0); l < slh.D; l++ {
		tk := cacheTree{l, trees[l]}
		pks, have := s.cache.trees[tk]
		switch modes[l] {
		case modeFull:
			for kp := uint32(0); kp < slh.Leaves; kp++ {
				o := first[l] + int(kp)*slh.Len
				pks[kp] = slh.WotsPK(pk, l, trees[l], kp, run.tops[o:o+slh.Len])
			}
			s.cache.trees[tk] = pks
		case modePartial:
			o := first[l]
			if slh.WotsPK(pk, l, trees[l], leaves[l], run.tops[o:o+slh.Len]) != pks[leaves[l]] {
				return done(nil, fmt.Errorf("tss: layer %d chain ends disagree with the cached tree", l))
			}
		case modeCached:
			if !have {
				return done(nil, fmt.Errorf("tss: cache holds a signature for layer %d but not its tree", l))
			}
		}
		roots[l], auths[l] = slh.XMSSTree(pk, l, trees[l], &pks, leaves[l])
	}
	if roots[slh.D-1] != s.Key.PKRoot {
		return done(nil, errors.New("tss: hypertree root does not match the group key"))
	}

	// 6. Final opening: the selected FORS secrets and, for every computed
	// layer, the chain values the WOTS+ digits select.
	var picks [][2]int
	srcs := []mpc.W2{run.forsSK}
	for i := range slh.K {
		picks = append(picks, [2]int{0, i*slh.ForsLeaves + int(fidx[i])})
	}
	for h := range slh.W {
		srcs = append(srcs, run.keep[h])
	}
	digits := make([][slh.Len]uint32, slh.D)
	for l := 0; l < slh.D; l++ {
		m := pkFors
		if l > 0 {
			m = roots[l-1]
		}
		digits[l] = slh.WotsDigits(&m)
		if modes[l] == modeCached {
			continue
		}
		for c := 0; c < slh.Len; c++ {
			picks = append(picks, [2]int{1 + int(digits[l][c]), keepAt[l] + c})
		}
	}
	opened := nodes(e.Open(e.Pick(srcs, picks).V, "signature secrets"), len(picks))

	// 7. Assemble the signature and update the cache.
	var sks [slh.K]slh.Node
	copy(sks[:], opened[:slh.K])
	for i := range slh.K {
		a := slh.ForsTreeAdrs(idxTree, idxLeaf, 0, uint32(i*slh.ForsLeaves)+fidx[i])
		if slh.F(pk, &a, &sks[i]) != run.forsLeaves[i*slh.ForsLeaves+int(fidx[i])] {
			return done(nil, fmt.Errorf("tss: opened FORS secret %d does not match its leaf", i))
		}
	}
	fauth, _ := slh.ForsTrees(pk, idxTree, idxLeaf, run.forsLeaves, fidx)
	sig = make([]byte, 0, slh.SigSize)
	sig = append(sig, r[:]...)
	sig = slh.AppendForsSig(sig, &sks, &fauth)
	next := slh.K
	for l := uint32(0); l < slh.D; l++ {
		key := cacheSig{l, trees[l], leaves[l]}
		if modes[l] == modeCached {
			sig = append(sig, s.cache.sigs[key]...)
			continue
		}
		var wots [slh.Len]slh.Node
		copy(wots[:], opened[next:next+slh.Len])
		next += slh.Len
		xs := slh.AppendXMSSSig(nil, &wots, &auths[l])
		s.cache.sigs[key] = xs
		sig = append(sig, xs...)
	}
	return done(sig, nil)
}

// Reconstruct rebuilds SK.seed from both halves. Only tests use it, to
// check that DKG produced a consistent key; the protocol never does this.
func (s *System) Reconstruct() slh.Node {
	w := s.E.Reconstruct(s.sN)
	n := slh.LanesNode(w[0], w[1])
	for i := range n {
		n[i] ^= s.sC[i]
	}
	return n
}
