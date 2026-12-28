package tss

import (
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/wanchain/pq-mpc-slh-dsa/mpc"
	"github.com/wanchain/pq-mpc-slh-dsa/slh"
)

func verifyCIRCL(t *testing.T, key GroupKey, msg, ctx, sig []byte) bool {
	t.Helper()
	pub := slhdsa.PublicKey{ID: slhdsa.SHAKE_128f}
	if err := pub.UnmarshalBinary(key.Bytes()); err != nil {
		t.Fatal(err)
	}
	return slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, ctx)
}

func TestDKGAndSign(t *testing.T) {
	sys, _, err := DKG(Config{N: 4, F: 1})
	if err != nil {
		t.Fatal(err)
	}
	// The key the shares encode is a normal SLH-DSA key with this public key.
	k := slh.KeyGen(sys.Reconstruct(), slh.Node{}, sys.Key.PKSeed)
	if k.PKRoot != sys.Key.PKRoot {
		t.Fatal("DKG root does not match the shared key")
	}
	msg, ctx := []byte("cross-chain transfer #1"), []byte("pqmpc")
	sig, rep, err := sys.Sign(msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyCIRCL(t, sys.Key, msg, ctx, sig) {
		t.Fatal("CIRCL rejects the threshold signature")
	}
	if len(rep.Blames) != 0 {
		t.Fatalf("unexpected blames: %v", rep.Blames)
	}
	t.Logf("sign: %v, %d AND gates, layers cached/partial/full = %v", rep.Duration, rep.Stats.ANDGates, rep.Layers)

	// Re-signing with the same R lands on the same hypertree path: every
	// XMSS signature comes from the cache and only FORS runs in MPC.
	r := slh.Node(sig[:slh.N])
	sys.testR = &r
	sig2, rep2, err := sys.Sign(msg, ctx)
	sys.testR = nil
	if err != nil || !verifyCIRCL(t, sys.Key, msg, ctx, sig2) {
		t.Fatalf("cached signature: %v", err)
	}
	if rep2.Layers != [3]int{slh.D, 0, 0} || rep2.Stats.ANDGates*10 > rep.Stats.ANDGates {
		t.Fatalf("cache not used: layers %v, AND gates %d vs %d", rep2.Layers, rep2.Stats.ANDGates, rep.Stats.ANDGates)
	}
	t.Logf("cached re-sign: %v, %d AND gates", rep2.Duration, rep2.Stats.ANDGates)
}

func TestFaultyNodesStillSign(t *testing.T) {
	if testing.Short() {
		t.Skip("n=7 signing takes a while")
	}
	faults := map[int]mpc.Fault{2: mpc.FaultMult, 5: mpc.FaultOpen}
	sys, _, err := DKG(Config{N: 7, F: 2, Faults: faults})
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("signed despite two malicious nodes")
	sig, _, err := sys.Sign(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyCIRCL(t, sys.Key, msg, nil, sig) {
		t.Fatal("CIRCL rejects the signature")
	}
	got := map[int]bool{}
	for _, b := range sys.E.Blames {
		got[b.Party] = true
	}
	if len(got) != 2 || !got[2] || !got[5] {
		t.Fatalf("blames = %v", sys.E.Blames)
	}
}

func TestFaultyDealerExcluded(t *testing.T) {
	sys, rep, err := DKG(Config{N: 4, F: 1, Faults: map[int]mpc.Fault{1: mpc.FaultDeal}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Blames) != 1 || rep.Blames[0].Party != 1 {
		t.Fatalf("blames = %v", rep.Blames)
	}
	msg := []byte("three honest nodes left")
	sig, _, err := sys.Sign(msg, nil)
	if err != nil || !verifyCIRCL(t, sys.Key, msg, nil, sig) {
		t.Fatalf("sign after exclusion: %v", err)
	}
}

func TestCoordinatorCheating(t *testing.T) {
	_, rep, err := DKG(Config{N: 4, F: 1, Faults: map[int]mpc.Fault{mpc.Coordinator: mpc.FaultInput}})
	if !errors.Is(err, ErrCoordinator) {
		t.Fatalf("err = %v", err)
	}
	if len(rep.Blames) != 1 || rep.Blames[0].Party != mpc.Coordinator {
		t.Fatalf("blames = %v", rep.Blames)
	}
}

// More than f misbehaving nodes break the honest-majority assumption: the
// session must stop with an error naming them, not crash.
func TestTooManyFaultsAborts(t *testing.T) {
	_, rep, err := DKG(Config{N: 4, F: 1, Faults: map[int]mpc.Fault{1: mpc.FaultMult, 2: mpc.FaultMult}})
	if err != mpc.ErrTooManyFaults {
		t.Fatalf("got %v, want ErrTooManyFaults", err)
	}
	if rep == nil || len(rep.Blames) < 2 {
		t.Fatalf("blames not reported: %+v", rep)
	}
}
