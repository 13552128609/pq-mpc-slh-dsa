package slh

import (
	"bytes"
	"encoding/binary"
)

// PrivateKey is a whole SLH-DSA key. The threshold protocol never builds
// one; it is here for the reference signer and for tests.
type PrivateKey struct {
	SKSeed, SKPrf, PKSeed, PKRoot Node
}

// PublicKey returns PK.seed || PK.root.
func (k *PrivateKey) PublicKey() []byte {
	return append(append([]byte(nil), k.PKSeed[:]...), k.PKRoot[:]...)
}

// KeyGen is FIPS 205 Algorithm 18 (slh_keygen_internal).
func KeyGen(skSeed, skPrf, pkSeed Node) PrivateKey {
	k := PrivateKey{SKSeed: skSeed, SKPrf: skPrf, PKSeed: pkSeed}
	k.PKRoot = k.xmssNode(0, HP, D-1, 0)
	return k
}

func (k *PrivateKey) wotsSK(layer uint32, tree uint64, kp, chain uint32) Node {
	a := WotsPRFAdrs(layer, tree, kp, chain)
	return PRF(&k.PKSeed, &k.SKSeed, &a)
}

func (k *PrivateKey) wotsPK(layer uint32, tree uint64, kp uint32) Node {
	tops := make([]Node, Len)
	for c := uint32(0); c < Len; c++ {
		tops[c] = Chain(&k.PKSeed, k.wotsSK(layer, tree, kp, c), 0, W-1, layer, tree, kp, c)
	}
	return WotsPK(&k.PKSeed, layer, tree, kp, tops)
}

func (k *PrivateKey) xmssNode(i, z, layer uint32, tree uint64) Node {
	if z == 0 {
		return k.wotsPK(layer, tree, i)
	}
	l := k.xmssNode(2*i, z-1, layer, tree)
	r := k.xmssNode(2*i+1, z-1, layer, tree)
	a := TreeAdrs(layer, tree, z, i)
	return Hn(&k.PKSeed, &a, &l, &r)
}

func (k *PrivateKey) xmssSign(dst []byte, msg *Node, idx, layer uint32, tree uint64) []byte {
	digits := WotsDigits(msg)
	var wots [Len]Node
	for c := uint32(0); c < Len; c++ {
		wots[c] = Chain(&k.PKSeed, k.wotsSK(layer, tree, idx, c), 0, digits[c], layer, tree, idx, c)
	}
	var auth [HP]Node
	for j := uint32(0); j < HP; j++ {
		auth[j] = k.xmssNode((idx>>j)^1, j, layer, tree)
	}
	return AppendXMSSSig(dst, &wots, &auth)
}

func (k *PrivateKey) forsSK(tree uint64, kp, index uint32) Node {
	a := ForsPRFAdrs(tree, kp, index)
	return PRF(&k.PKSeed, &k.SKSeed, &a)
}

// SignWithR signs M' with a caller-chosen randomizer R. FIPS 205 derives R
// as PRF_msg(SK.prf, opt_rand, M'); verification never checks how R was
// chosen, which is what lets the threshold protocol pick R jointly.
func (k *PrivateKey) SignWithR(msg []byte, r Node) []byte {
	digest := HMsg(&r, &k.PKSeed, &k.PKRoot, msg)
	md, idxTree, idxLeaf := ParseDigest(&digest)
	idx := ForsIndices(md)

	leaves := make([]Node, K*ForsLeaves)
	for i := range leaves {
		sk := k.forsSK(idxTree, idxLeaf, uint32(i))
		a := ForsTreeAdrs(idxTree, idxLeaf, 0, uint32(i))
		leaves[i] = F(&k.PKSeed, &a, &sk)
	}
	var sks [K]Node
	for i := 0; i < K; i++ {
		sks[i] = k.forsSK(idxTree, idxLeaf, uint32(i)*ForsLeaves+idx[i])
	}
	auth, pkFors := ForsTrees(&k.PKSeed, idxTree, idxLeaf, leaves, idx)

	sig := make([]byte, 0, SigSize)
	sig = append(sig, r[:]...)
	sig = AppendForsSig(sig, &sks, &auth)

	trees, lv := LayerPath(idxTree, idxLeaf)
	m := pkFors
	for j := uint32(0); j < D; j++ {
		sig = k.xmssSign(sig, &m, lv[j], j, trees[j])
		m = k.xmssNode(0, HP, j, trees[j])
	}
	return sig
}

// SignInternal is FIPS 205 Algorithm 19 with R = PRF_msg(SK.prf, optRand, M').
func (k *PrivateKey) SignInternal(msg []byte, optRand Node) []byte {
	return k.SignWithR(msg, PRFMsg(&k.SKPrf, &optRand, msg))
}

// VerifyInternal is FIPS 205 Algorithm 20 on M'.
func VerifyInternal(pk []byte, msg, sig []byte) bool {
	if len(pk) != PKSize || len(sig) != SigSize {
		return false
	}
	var pkSeed, pkRoot, r Node
	copy(pkSeed[:], pk[:N])
	copy(pkRoot[:], pk[N:])
	copy(r[:], sig[:N])
	digest := HMsg(&r, &pkSeed, &pkRoot, msg)
	md, idxTree, idxLeaf := ParseDigest(&digest)
	idx := ForsIndices(md)

	node := func(off int) (n Node) { copy(n[:], sig[off:off+N]); return }
	off := N
	var roots [K]Node
	for i := 0; i < K; i++ {
		sk := node(off)
		off += N
		ti := uint32(i)*ForsLeaves + idx[i]
		a := ForsTreeAdrs(idxTree, idxLeaf, 0, ti)
		cur := F(&pkSeed, &a, &sk)
		for z := uint32(0); z < A; z++ {
			au := node(off)
			off += N
			a = ForsTreeAdrs(idxTree, idxLeaf, z+1, ti>>(z+1))
			if (idx[i]>>z)&1 == 0 {
				cur = Hn(&pkSeed, &a, &cur, &au)
			} else {
				cur = Hn(&pkSeed, &a, &au, &cur)
			}
		}
		roots[i] = cur
	}
	ra := ForsRootsAdrs(idxTree, idxLeaf)
	m := T(&pkSeed, &ra, roots[:])

	trees, lv := LayerPath(idxTree, idxLeaf)
	for j := uint32(0); j < D; j++ {
		digits := WotsDigits(&m)
		tops := make([]Node, Len)
		for c := uint32(0); c < Len; c++ {
			tops[c] = Chain(&pkSeed, node(off), digits[c], W-1-digits[c], j, trees[j], lv[j], c)
			off += N
		}
		cur := WotsPK(&pkSeed, j, trees[j], lv[j], tops)
		for z := uint32(0); z < HP; z++ {
			au := node(off)
			off += N
			a := TreeAdrs(j, trees[j], z+1, lv[j]>>(z+1))
			if (lv[j]>>z)&1 == 0 {
				cur = Hn(&pkSeed, &a, &cur, &au)
			} else {
				cur = Hn(&pkSeed, &a, &au, &cur)
			}
		}
		m = cur
	}
	return bytes.Equal(m[:], pkRoot[:])
}

// NodeLanes splits a node into its two little-endian Keccak lanes.
func NodeLanes(n *Node) (lo, hi uint64) {
	return binary.LittleEndian.Uint64(n[:8]), binary.LittleEndian.Uint64(n[8:])
}

// LanesNode is the inverse of NodeLanes.
func LanesNode(lo, hi uint64) (n Node) {
	binary.LittleEndian.PutUint64(n[:8], lo)
	binary.LittleEndian.PutUint64(n[8:], hi)
	return
}

// PubLanes returns the six lanes PK.seed || ADRS that open every F/PRF call.
func PubLanes(pkSeed *Node, a *Adrs) (l [6]uint64) {
	l[0], l[1] = NodeLanes(pkSeed)
	for i := 0; i < 4; i++ {
		l[2+i] = binary.LittleEndian.Uint64(a[8*i:])
	}
	return
}
