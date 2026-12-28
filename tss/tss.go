// Package tss is the threshold SLH-DSA-SHAKE-128f protocol: a coordinator C
// and n >= 3f+1 nodes jointly hold one SLH-DSA key, with
//
//	SK.seed = s_C XOR s_N
//
// where s_C is known only to C and s_N is RSS-shared among the nodes.
// Nothing can be signed without C, C alone can sign nothing, and nobody,
// C included, ever holds SK.seed. Signatures are plain FIPS 205
// signatures that any standard verifier accepts.
//
// Every party runs inside one process (see package mpc); the protocol
// logic, the messages and the checks are the ones a deployment would run.
package tss

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/wanchain/pq-mpc-slh-dsa/mpc"
	"github.com/wanchain/pq-mpc-slh-dsa/rss"
	"github.com/wanchain/pq-mpc-slh-dsa/slh"
)

// ErrCoordinator means the coordinator was caught deviating; the session
// aborts because nothing can be signed without it.
var ErrCoordinator = errors.New("tss: coordinator blamed, session aborted")

// Config sets up a system.
type Config struct {
	N, F   int
	Faults map[int]mpc.Fault // by node index, or mpc.Coordinator
}

// GroupKey is the group's SLH-DSA public key.
type GroupKey struct{ PKSeed, PKRoot slh.Node }

// Bytes returns PK.seed || PK.root, the FIPS 205 public key encoding.
func (g GroupKey) Bytes() []byte {
	return append(append([]byte(nil), g.PKSeed[:]...), g.PKRoot[:]...)
}

// System is the state after DKG: the coordinator's secret, the nodes'
// shares, and the public cache of deterministic hypertree parts.
type System struct {
	E   *mpc.Engine
	Key GroupKey

	sid   [16]byte
	sC    slh.Node // known only to the coordinator
	cC    slh.Node // public commitment to s_C
	sN    mpc.Vec  // nodes' RSS shares of s_N (2 words)
	cache *cache
	testR *slh.Node // tests only: fixes R to reach the same hypertree path twice
}

// Report describes one run.
type Report struct {
	Stats    mpc.Stats
	Duration time.Duration
	Layers   [3]int // hypertree layers taken from cache, partly computed, fully computed
	Blames   []mpc.Blame
}

type cacheTree struct {
	layer uint32
	tree  uint64
}

type cacheSig struct {
	layer uint32
	tree  uint64
	leaf  uint32
}

// cache holds public, deterministic parts of the hypertree: the leaf
// public keys of every XMSS tree computed so far, and every XMSS signature
// produced so far (it signs a child root or a FORS key that depend only on
// the address, so it never changes).
type cache struct {
	trees map[cacheTree][slh.Leaves]slh.Node
	sigs  map[cacheSig][]byte
}

func randNode() (n slh.Node) {
	if _, err := rand.Read(n[:]); err != nil {
		panic(err)
	}
	return
}

func nodeWords(n slh.Node) []uint64 {
	lo, hi := slh.NodeLanes(&n)
	return []uint64{lo, hi}
}

// nodes converts an opened W2 (words: lows then highs) to nodes.
func nodes(w []uint64, b int) []slh.Node {
	out := make([]slh.Node, b)
	for i := range out {
		out[i] = slh.LanesNode(w[i], w[b+i])
	}
	return out
}

func (s *System) commitSC(sc slh.Node) slh.Node {
	tag := s.commitTag()
	in := make([]byte, 0, 64)
	for _, l := range tag {
		in = binary.LittleEndian.AppendUint64(in, l)
	}
	in = append(in, sc[:]...)
	var out slh.Node
	copy(out[:], sha3.SumSHAKE256(in, slh.N))
	return out
}

// commitTag is the public 48-byte prefix of the commitment to s_C.
func (s *System) commitTag() (l [6]uint64) {
	var b [48]byte
	copy(b[:], "pqmpc/cC")
	copy(b[8:], s.sid[:])
	for i := range l {
		l[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return
}

// coinToss is a commit-reveal among C and the active nodes. A party that
// does not reveal is blamed and dropped (for C, the session aborts).
func (s *System) coinToss(label string, extra []byte) (slh.Node, error) {
	parts := []int{mpc.Coordinator}
	for p, a := range s.E.Active {
		if a {
			parts = append(parts, p)
		}
	}
	rho := map[int]slh.Node{}
	commits := map[int]slh.Node{}
	commit := func(p int, r slh.Node) (c slh.Node) {
		h := sha3.NewSHAKE256()
		h.Write([]byte("pqmpc/commit/" + label))
		h.Write(s.sid[:])
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(p)))
		h.Write(r[:])
		h.Read(c[:])
		return
	}
	for _, p := range parts {
		rho[p] = randNode()
		commits[p] = commit(p, rho[p])
	}
	h := sha3.NewSHAKE256()
	h.Write([]byte("pqmpc/coin/" + label))
	h.Write(s.sid[:])
	h.Write(extra)
	for _, p := range parts {
		if s.E.Faulty(p, mpc.FaultReveal) {
			s.E.Blame(p, "commit-reveal "+label, "committed but did not reveal")
			if p == mpc.Coordinator {
				return slh.Node{}, ErrCoordinator
			}
			continue
		}
		if commit(p, rho[p]) != commits[p] {
			s.E.Blame(p, "commit-reveal "+label, "revealed value does not open its commitment")
			continue
		}
		r := rho[p]
		h.Write(r[:])
	}
	var out slh.Node
	h.Read(out[:])
	return out, nil
}

// inputSC has C deal s_C to the nodes and checks it against the public
// commitment inside MPC, so C cannot feed in a different value.
func (s *System) inputSC() (mpc.Vec, error) {
	sc := s.sC
	if s.E.Faulty(mpc.Coordinator, mpc.FaultInput) {
		sc[0] ^= 1
	}
	v, err := s.E.Deal(mpc.Coordinator, nodeWords(sc), "s_C")
	if err != nil {
		return mpc.Vec{}, ErrCoordinator
	}
	c := s.E.Shake256([][6]uint64{s.commitTag()}, mpc.W2{V: v, B: 1})
	if nodes(s.E.Open(c.V, "commitment check"), 1)[0] != s.cC {
		s.E.Blame(mpc.Coordinator, "input s_C", "the dealt value does not match the public commitment c_C")
		return mpc.Vec{}, ErrCoordinator
	}
	return v, nil
}

// DKG generates the group key with no dealer. C contributes s_C and a
// public commitment to it; each node contributes a random share of s_N;
// the top XMSS tree is computed in MPC and only its root is published.
func DKG(cfg Config) (sys *System, rep *Report, err error) {
	start := time.Now()
	sch, err := rss.New(cfg.N, cfg.F)
	if err != nil {
		return nil, nil, err
	}
	e, err := mpc.New(sch, cfg.Faults)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			if r != mpc.ErrTooManyFaults {
				panic(r)
			}
			rep = &Report{Stats: e.Stats, Duration: time.Since(start), Blames: e.Blames}
			sys, err = nil, mpc.ErrTooManyFaults
		}
	}()
	s := &System{E: e, cache: &cache{trees: map[cacheTree][slh.Leaves]slh.Node{}, sigs: map[cacheSig][]byte{}}}
	sid := randNode()
	copy(s.sid[:], sid[:])
	rep = &Report{}
	done := func(err error) (*System, *Report, error) {
		rep.Stats, rep.Duration, rep.Blames = e.Stats, time.Since(start), e.Blames
		return s, rep, err
	}

	if s.Key.PKSeed, err = s.coinToss("PK.seed", nil); err != nil {
		return done(err)
	}
	s.sC = randNode()
	s.cC = s.commitSC(s.sC)

	s.sN = e.Alloc(2)
	for p := 0; p < cfg.N; p++ {
		if !e.Active[p] {
			continue
		}
		u, err := e.Deal(p, nodeWords(randNode()), fmt.Sprintf("s_N contribution of node %d", p))
		if err != nil {
			continue // dealer blamed; its contribution is left out
		}
		e.XorInto(s.sN, u)
	}

	scv, err := s.inputSC()
	if err != nil {
		return done(err)
	}
	sk := e.Xor(scv, s.sN)

	var jobs []chainJob
	for kp := uint32(0); kp < slh.Leaves; kp++ {
		for c := uint32(0); c < slh.Len; c++ {
			jobs = append(jobs, chainJob{slh.D - 1, 0, kp, c})
		}
	}
	run, err := s.runHashes(sk, nil, jobs, nil)
	if err != nil {
		return done(err)
	}
	var pks [slh.Leaves]slh.Node
	for kp := range pks {
		pks[kp] = slh.WotsPK(&s.Key.PKSeed, slh.D-1, 0, uint32(kp), run.tops[kp*slh.Len:(kp+1)*slh.Len])
	}
	s.Key.PKRoot = slh.XMSSRoot(&s.Key.PKSeed, slh.D-1, 0, &pks)
	s.cache.trees[cacheTree{slh.D - 1, 0}] = pks
	return done(nil)
}

// recoverFaults ends a signing session cleanly when more than f nodes have
// been blamed (see mpc.ErrTooManyFaults).
func (s *System) recoverFaults(rep **Report, err *error) {
	if r := recover(); r != nil {
		if r != mpc.ErrTooManyFaults {
			panic(r)
		}
		*err = mpc.ErrTooManyFaults
		if *rep == nil {
			*rep = &Report{}
		}
		(*rep).Blames = append([]mpc.Blame(nil), s.E.Blames...)
	}
}

// chainJob is one WOTS+ chain to evaluate in MPC.
type chainJob struct {
	layer uint32
	tree  uint64
	kp    uint32
	chain uint32
}

type forsJob struct {
	tree uint64
	kp   uint32
}

type hashRun struct {
	forsSK     mpc.W2     // all K*64 FORS secrets, still shared
	forsLeaves []slh.Node // opened
	tops       []slh.Node // opened chain ends, one per chain job
	keep       [slh.W]mpc.W2
}

// runHashes evaluates in MPC every hash whose input is secret: the FORS
// secrets and leaves (if fors != nil) and the WOTS+ chains in jobs, all
// chains advancing together, 16 batched SHAKE256 rounds in all. Chain ends
// and FORS leaves are public and are opened; the intermediate chain values
// of the chains listed in keep stay shared for the final opening.
func (s *System) runHashes(sk mpc.Vec, fors *forsJob, jobs []chainJob, keep []int) (*hashRun, error) {
	e, pk := s.E, &s.Key.PKSeed
	nf := 0
	if fors != nil {
		nf = slh.K * slh.ForsLeaves
	}
	nc := len(jobs)
	run := &hashRun{}

	// Step 0: all PRF calls (FORS secrets and chain starts).
	pub := make([][6]uint64, 0, nf+nc)
	for i := 0; i < nf; i++ {
		a := slh.ForsPRFAdrs(fors.tree, fors.kp, uint32(i))
		pub = append(pub, slh.PubLanes(pk, &a))
	}
	for _, j := range jobs {
		a := slh.WotsPRFAdrs(j.layer, j.tree, j.kp, j.chain)
		pub = append(pub, slh.PubLanes(pk, &a))
	}
	out := e.Shake256(pub, e.Broadcast(sk, nf+nc))
	if nf > 0 {
		run.forsSK = e.Slice(out, 0, nf)
	}

	// Step 1: FORS leaves F(sk) and the first chain step, in one batch.
	pub = pub[:0]
	for i := 0; i < nf; i++ {
		a := slh.ForsTreeAdrs(fors.tree, fors.kp, 0, uint32(i))
		pub = append(pub, slh.PubLanes(pk, &a))
	}
	for _, j := range jobs {
		a := slh.WotsHashAdrs(j.layer, j.tree, j.kp, j.chain, 0)
		pub = append(pub, slh.PubLanes(pk, &a))
	}
	x := e.Slice(out, nf, nf+nc)
	run.keep[0] = e.Gather(x, keep)
	if nf+nc > 0 {
		out = e.Shake256(pub, out)
	}
	if nf > 0 {
		leaves := e.Slice(out, 0, nf)
		run.forsLeaves = nodes(e.Open(leaves.V, "FORS leaves"), nf)
	}
	x = e.Slice(out, nf, nf+nc)

	// Steps 2..15: the remaining chain steps.
	for h := uint32(1); h < slh.W-1 && nc > 0; h++ {
		run.keep[h] = e.Gather(x, keep)
		pub = pub[:0]
		for _, j := range jobs {
			a := slh.WotsHashAdrs(j.layer, j.tree, j.kp, j.chain, h)
			pub = append(pub, slh.PubLanes(pk, &a))
		}
		x = e.Shake256(pub, x)
	}
	run.keep[slh.W-1] = e.Gather(x, keep)
	if nc > 0 {
		run.tops = nodes(e.Open(x.V, "WOTS+ chain ends"), nc)
	}
	for h := range run.keep {
		if run.keep[h].V.Sh == nil { // no chains to run: keep empty batches
			run.keep[h] = e.Gather(x, nil)
		}
	}
	return run, nil
}
