package slh

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

func randNode(t *testing.T) (n Node) {
	if _, err := rand.Read(n[:]); err != nil {
		t.Fatal(err)
	}
	return
}

// The reference signer must match CIRCL byte for byte, and CIRCL must accept
// signatures made with an arbitrary R.
func TestReferenceMatchesCIRCL(t *testing.T) {
	skSeed, skPrf, pkSeed := randNode(t), randNode(t), randNode(t)
	seed := append(append(append([]byte{}, skSeed[:]...), skPrf[:]...), pkSeed[:]...)
	cpub, cpriv, err := slhdsa.GenerateKey(bytes.NewReader(seed), slhdsa.SHAKE_128f)
	if err != nil {
		t.Fatal(err)
	}
	k := KeyGen(skSeed, skPrf, pkSeed)
	cpk, _ := cpub.MarshalBinary()
	if !bytes.Equal(cpk, k.PublicKey()) {
		t.Fatalf("public key mismatch")
	}

	msg, ctx := []byte("threshold slh-dsa"), []byte("ctx")
	want, err := slhdsa.SignDeterministic(&cpriv, slhdsa.NewMessage(msg), ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := k.SignInternal(MsgPrime(msg, ctx), pkSeed) // deterministic: opt_rand = PK.seed
	if !bytes.Equal(got, want) {
		t.Fatalf("signature differs from CIRCL")
	}
	if !VerifyInternal(k.PublicKey(), MsgPrime(msg, ctx), got) {
		t.Fatalf("reference verify rejects")
	}

	r := randNode(t)
	sig := k.SignWithR(MsgPrime(msg, ctx), r)
	if !slhdsa.Verify(&cpub, slhdsa.NewMessage(msg), sig, ctx) {
		t.Fatalf("CIRCL rejects a signature with a free R")
	}
	sig[100] ^= 1
	if VerifyInternal(k.PublicKey(), MsgPrime(msg, ctx), sig) {
		t.Fatalf("reference verify accepts a tampered signature")
	}
}

func TestSizes(t *testing.T) {
	if SigSize != 17088 {
		t.Fatalf("SigSize = %d", SigSize)
	}
}
