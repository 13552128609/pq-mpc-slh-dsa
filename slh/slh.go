// Package slh implements the clear-text parts of SLH-DSA-SHAKE-128f
// (FIPS 205) that the threshold protocol needs: parameters, addresses,
// the tweakable hash functions, digest parsing, and the public tree
// computations done on opened values. ref.go adds a plain reference signer
// used by tests and as a correctness oracle.
package slh

import (
	"crypto/sha3"
	"encoding/binary"
)

// SLH-DSA-SHAKE-128f parameters (FIPS 205, Table 2).
const (
	N          = 16
	H          = 66
	D          = 22
	HP         = 3 // h' : height of one XMSS tree
	A          = 6
	K          = 33
	LgW        = 4
	W          = 16
	M          = 34
	Len1       = 32
	Len2       = 3
	Len        = Len1 + Len2 // 35 WOTS+ chains
	Leaves     = 1 << HP     // 8 leaves per XMSS tree
	ForsLeaves = 1 << A      // 64 leaves per FORS tree

	MDBytes   = (K*A + 7) / 8           // 25
	TreeBytes = (H - H/D + 7) / 8       // 8
	LeafBytes = (H + 8*D - 1) / (8 * D) // 1

	XMSSSigSize = (Len + HP) * N
	ForsSigSize = K * (1 + A) * N
	SigSize     = N + ForsSigSize + D*XMSSSigSize // 17088
	PKSize      = 2 * N
)

// Address types (FIPS 205, Section 4.2).
const (
	AdrsWotsHash uint32 = iota
	AdrsWotsPK
	AdrsTree
	AdrsForsTree
	AdrsForsRoots
	AdrsWotsPRF
	AdrsForsPRF
)

// Node is an n-byte hash value.
type Node = [N]byte

// Adrs is the uncompressed 32-byte address used by the SHAKE parameter sets.
type Adrs [32]byte

func (a *Adrs) SetLayer(l uint32) { binary.BigEndian.PutUint32(a[0:], l) }
func (a *Adrs) SetTree(t uint64) {
	binary.BigEndian.PutUint32(a[4:], 0)
	binary.BigEndian.PutUint64(a[8:], t)
}
func (a *Adrs) SetTypeAndClear(t uint32) {
	binary.BigEndian.PutUint32(a[16:], t)
	clear(a[20:])
}
func (a *Adrs) SetKeyPair(i uint32)    { binary.BigEndian.PutUint32(a[20:], i) }
func (a *Adrs) KeyPair() uint32        { return binary.BigEndian.Uint32(a[20:]) }
func (a *Adrs) SetChain(i uint32)      { binary.BigEndian.PutUint32(a[24:], i) }
func (a *Adrs) SetTreeHeight(i uint32) { a.SetChain(i) }
func (a *Adrs) SetHash(i uint32)       { binary.BigEndian.PutUint32(a[28:], i) }
func (a *Adrs) SetTreeIndex(i uint32)  { a.SetHash(i) }
func (a *Adrs) TreeIndex() uint32      { return binary.BigEndian.Uint32(a[28:]) }

// Address constructors for the hash calls the protocol evaluates.

func WotsPRFAdrs(layer uint32, tree uint64, kp, chain uint32) (a Adrs) {
	a.SetLayer(layer)
	a.SetTree(tree)
	a.SetTypeAndClear(AdrsWotsPRF)
	a.SetKeyPair(kp)
	a.SetChain(chain)
	return
}

func WotsHashAdrs(layer uint32, tree uint64, kp, chain, hash uint32) (a Adrs) {
	a.SetLayer(layer)
	a.SetTree(tree)
	a.SetTypeAndClear(AdrsWotsHash)
	a.SetKeyPair(kp)
	a.SetChain(chain)
	a.SetHash(hash)
	return
}

func WotsPKAdrs(layer uint32, tree uint64, kp uint32) (a Adrs) {
	a.SetLayer(layer)
	a.SetTree(tree)
	a.SetTypeAndClear(AdrsWotsPK)
	a.SetKeyPair(kp)
	return
}

func TreeAdrs(layer uint32, tree uint64, height, index uint32) (a Adrs) {
	a.SetLayer(layer)
	a.SetTree(tree)
	a.SetTypeAndClear(AdrsTree)
	a.SetTreeHeight(height)
	a.SetTreeIndex(index)
	return
}

func ForsPRFAdrs(tree uint64, kp, index uint32) (a Adrs) {
	a.SetTree(tree)
	a.SetTypeAndClear(AdrsForsPRF)
	a.SetKeyPair(kp)
	a.SetTreeIndex(index)
	return
}

func ForsTreeAdrs(tree uint64, kp, height, index uint32) (a Adrs) {
	a.SetTree(tree)
	a.SetTypeAndClear(AdrsForsTree)
	a.SetKeyPair(kp)
	a.SetTreeHeight(height)
	a.SetTreeIndex(index)
	return
}

func ForsRootsAdrs(tree uint64, kp uint32) (a Adrs) {
	a.SetTree(tree)
	a.SetTypeAndClear(AdrsForsRoots)
	a.SetKeyPair(kp)
	return
}

func shake(out []byte, parts ...[]byte) {
	h := sha3.NewSHAKE256()
	for _, p := range parts {
		h.Write(p)
	}
	h.Read(out)
}

// F(PK.seed, ADRS, M1).
func F(pkSeed *Node, a *Adrs, m *Node) (o Node) {
	shake(o[:], pkSeed[:], a[:], m[:])
	return
}

// Hn is H(PK.seed, ADRS, l || r).
func Hn(pkSeed *Node, a *Adrs, l, r *Node) (o Node) {
	shake(o[:], pkSeed[:], a[:], l[:], r[:])
	return
}

// T compresses a list of nodes: T_l(PK.seed, ADRS, M).
func T(pkSeed *Node, a *Adrs, ms []Node) (o Node) {
	h := sha3.NewSHAKE256()
	h.Write(pkSeed[:])
	h.Write(a[:])
	for i := range ms {
		h.Write(ms[i][:])
	}
	h.Read(o[:])
	return
}

// PRF(PK.seed, SK.seed, ADRS).
func PRF(pkSeed, skSeed *Node, a *Adrs) (o Node) {
	shake(o[:], pkSeed[:], a[:], skSeed[:])
	return
}

// PRFMsg(SK.prf, opt_rand, M).
func PRFMsg(skPrf, optRand *Node, msg []byte) (o Node) {
	shake(o[:], skPrf[:], optRand[:], msg)
	return
}

// HMsg(R, PK.seed, PK.root, M).
func HMsg(r, pkSeed, pkRoot *Node, msg []byte) (o [M]byte) {
	shake(o[:], r[:], pkSeed[:], pkRoot[:], msg)
	return
}

// Base2b is FIPS 205 Algorithm 4.
func Base2b(x []byte, b uint, outLen int) []uint32 {
	out := make([]uint32, outLen)
	in, bits, total := 0, uint(0), uint32(0)
	for i := range out {
		for bits < b {
			total = total<<8 | uint32(x[in])
			in++
			bits += 8
		}
		bits -= b
		out[i] = (total >> bits) & (1<<b - 1)
	}
	return out
}

// ParseDigest splits H_msg's output into md, idx_tree and idx_leaf.
func ParseDigest(d *[M]byte) (md []byte, idxTree uint64, idxLeaf uint32) {
	md = append([]byte(nil), d[:MDBytes]...)
	var t uint64
	for _, c := range d[MDBytes : MDBytes+TreeBytes] {
		t = t<<8 | uint64(c)
	}
	idxTree = t & (1<<(H-H/D) - 1)
	var l uint32
	for _, c := range d[MDBytes+TreeBytes : MDBytes+TreeBytes+LeafBytes] {
		l = l<<8 | uint32(c)
	}
	idxLeaf = l & (Leaves - 1)
	return
}

// WotsDigits returns the 35 base-w digits (message + checksum) that a
// WOTS+ signature on m reveals.
func WotsDigits(m *Node) (out [Len]uint32) {
	msg := Base2b(m[:], LgW, Len1)
	var csum uint32
	for _, v := range msg {
		csum += W - 1 - v
	}
	csum <<= (8 - (Len2*LgW)%8) % 8
	c := Base2b([]byte{byte(csum >> 8), byte(csum)}, LgW, Len2)
	copy(out[:], msg)
	copy(out[Len1:], c)
	return
}

// ForsIndices returns the k leaf indices that md selects.
func ForsIndices(md []byte) []uint32 { return Base2b(md, A, K) }

// LayerPath gives the XMSS tree and leaf used at each hypertree layer.
func LayerPath(idxTree uint64, idxLeaf uint32) (trees [D]uint64, leaves [D]uint32) {
	trees[0], leaves[0] = idxTree, idxLeaf
	for j := 1; j < D; j++ {
		leaves[j] = uint32(trees[j-1] & (Leaves - 1))
		trees[j] = trees[j-1] >> HP
	}
	return
}

// Chain is FIPS 205 Algorithm 5 on a WOTS+ hash address.
func Chain(pkSeed *Node, x Node, i, s uint32, layer uint32, tree uint64, kp, chain uint32) Node {
	for j := i; j < i+s; j++ {
		a := WotsHashAdrs(layer, tree, kp, chain, j)
		x = F(pkSeed, &a, &x)
	}
	return x
}

// MsgPrime builds the pure (non-prehash) message M' = 0 || |ctx| || ctx || M.
func MsgPrime(msg, ctx []byte) []byte {
	if len(ctx) > 255 {
		panic("slh: context longer than 255 bytes")
	}
	out := make([]byte, 0, 2+len(ctx)+len(msg))
	out = append(out, 0, byte(len(ctx)))
	out = append(out, ctx...)
	return append(out, msg...)
}
