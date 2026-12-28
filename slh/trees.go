package slh

// Public tree computations. Everything here runs on values that are public
// once opened (WOTS+ chain tops, FORS leaves), so it needs no MPC.

// WotsPK compresses the 35 chain tops of one WOTS+ key into its public key.
func WotsPK(pkSeed *Node, layer uint32, tree uint64, kp uint32, tops []Node) Node {
	a := WotsPKAdrs(layer, tree, kp)
	return T(pkSeed, &a, tops)
}

// XMSSTree builds an XMSS tree from its 8 leaf public keys and returns the
// root and the authentication path of leaf.
func XMSSTree(pkSeed *Node, layer uint32, tree uint64, leafPKs *[Leaves]Node, leaf uint32) (root Node, auth [HP]Node) {
	level := leafPKs[:]
	for z := uint32(0); z < HP; z++ {
		auth[z] = level[(leaf>>z)^1]
		next := make([]Node, len(level)/2)
		for i := range next {
			a := TreeAdrs(layer, tree, z+1, uint32(i))
			next[i] = Hn(pkSeed, &a, &level[2*i], &level[2*i+1])
		}
		level = next
	}
	return level[0], auth
}

// XMSSRoot is XMSSTree without the path.
func XMSSRoot(pkSeed *Node, layer uint32, tree uint64, leafPKs *[Leaves]Node) Node {
	r, _ := XMSSTree(pkSeed, layer, tree, leafPKs, 0)
	return r
}

// ForsTrees builds the k FORS trees from all their leaves (leaf = F(sk))
// and returns the authentication paths for the selected indices and the
// FORS public key.
func ForsTrees(pkSeed *Node, tree uint64, kp uint32, leaves []Node, idx []uint32) (auth [K][A]Node, pk Node) {
	var roots [K]Node
	for i := 0; i < K; i++ {
		level := leaves[i*ForsLeaves : (i+1)*ForsLeaves]
		for z := uint32(0); z < A; z++ {
			auth[i][z] = level[(idx[i]>>z)^1]
			next := make([]Node, len(level)/2)
			for j := range next {
				g := uint32(i)<<(A-z-1) + uint32(j) // global index at height z+1
				a := ForsTreeAdrs(tree, kp, z+1, g)
				next[j] = Hn(pkSeed, &a, &level[2*j], &level[2*j+1])
			}
			level = next
		}
		roots[i] = level[0]
	}
	a := ForsRootsAdrs(tree, kp)
	return auth, T(pkSeed, &a, roots[:])
}

// AppendXMSSSig appends a WOTS+ signature and its authentication path.
func AppendXMSSSig(dst []byte, wots *[Len]Node, auth *[HP]Node) []byte {
	for i := range wots {
		dst = append(dst, wots[i][:]...)
	}
	for i := range auth {
		dst = append(dst, auth[i][:]...)
	}
	return dst
}

// AppendForsSig appends the FORS signature: per tree, the revealed secret
// followed by its authentication path.
func AppendForsSig(dst []byte, sks *[K]Node, auth *[K][A]Node) []byte {
	for i := 0; i < K; i++ {
		dst = append(dst, sks[i][:]...)
		for j := 0; j < A; j++ {
			dst = append(dst, auth[i][j][:]...)
		}
	}
	return dst
}
