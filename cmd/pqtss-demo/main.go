// Command pqtss-demo runs the threshold SLH-DSA prototype end to end: DKG
// among a coordinator and n nodes, threshold signing, and verification of
// the result with an independent FIPS 205 implementation (CIRCL).
//
//	go run ./cmd/pqtss-demo -n 4 -f 1
//	go run ./cmd/pqtss-demo -n 7 -f 2 -faults 2:mult,5:open
//	go run ./cmd/pqtss-demo -faults C:input
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/wanchain/pq-mpc-slh-dsa/mpc"
	"github.com/wanchain/pq-mpc-slh-dsa/tss"
)

var faultNames = map[string]mpc.Fault{
	"deal":     mpc.FaultDeal,
	"open":     mpc.FaultOpen,
	"mult":     mpc.FaultMult,
	"complain": mpc.FaultComplain,
	"reveal":   mpc.FaultReveal,
	"input":    mpc.FaultInput,
}

func parseFaults(s string) (map[int]mpc.Fault, error) {
	out := map[int]mpc.Fault{}
	if s == "" {
		return out, nil
	}
	for _, item := range strings.Split(s, ",") {
		who, what, ok := strings.Cut(item, ":")
		f, known := faultNames[what]
		if !ok || !known {
			return nil, fmt.Errorf("bad fault %q (want node:kind, kinds: deal open mult complain reveal input)", item)
		}
		p := mpc.Coordinator
		if who != "C" {
			n, err := strconv.Atoi(who)
			if err != nil {
				return nil, fmt.Errorf("bad party %q", who)
			}
			p = n
		}
		out[p] |= f
	}
	return out, nil
}

func printBlames(bs []mpc.Blame) {
	for _, b := range bs {
		fmt.Println("  ! " + b.String())
	}
}

func mb(words uint64) string { return fmt.Sprintf("%.1f MB", float64(words)*8/1e6) }

func main() {
	n := flag.Int("n", 4, "number of nodes (n >= 3f+1)")
	f := flag.Int("f", 1, "malicious nodes tolerated")
	msg := flag.String("msg", "hello, post-quantum threshold signatures", "message to sign")
	ctx := flag.String("ctx", "", "FIPS 205 context string")
	count := flag.Int("count", 1, "number of signatures (later ones reuse the public cache)")
	faultsFlag := flag.String("faults", "", "simulated misbehaviour, e.g. 2:mult,5:open or C:input")
	flag.Parse()

	faults, err := parseFaults(*faultsFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	fmt.Printf("DKG: coordinator + %d nodes, f = %d\n", *n, *f)
	sys, rep, err := tss.DKG(tss.Config{N: *n, F: *f, Faults: faults})
	if rep != nil {
		printBlames(rep.Blames)
	}
	if err != nil {
		fmt.Println("DKG aborted:", err)
		os.Exit(1)
	}
	fmt.Printf("  group public key  %s\n", hex.EncodeToString(sys.Key.Bytes()))
	fmt.Printf("  %v, %d AND gates in MPC\n\n", rep.Duration.Round(1e6), rep.Stats.ANDGates)

	pub := slhdsa.PublicKey{ID: slhdsa.SHAKE_128f}
	if err := pub.UnmarshalBinary(sys.Key.Bytes()); err != nil {
		panic(err)
	}
	for i := 0; i < *count; i++ {
		m := []byte(*msg)
		if *count > 1 {
			m = fmt.Appendf(nil, "%s #%d", *msg, i+1)
		}
		fmt.Printf("Sign %q\n", m)
		sig, rep, err := sys.Sign(m, []byte(*ctx))
		printBlames(rep.Blames)
		if err != nil {
			fmt.Println("  signing aborted:", err)
			os.Exit(1)
		}
		ok := slhdsa.Verify(&pub, slhdsa.NewMessage(m), sig, []byte(*ctx))
		st := rep.Stats
		fmt.Printf("  signature         %d bytes, CIRCL FIPS 205 verify: %v\n", len(sig), ok)
		fmt.Printf("  time              %v\n", rep.Duration.Round(1e6))
		fmt.Printf("  hypertree layers  %d cached, %d partial, %d full\n", rep.Layers[0], rep.Layers[1], rep.Layers[2])
		fmt.Printf("  AND gates         %d in %d rounds\n", st.ANDGates, st.ANDLayers)
		fmt.Printf("  traffic (all)     mult %s, open %s, deal %s\n", mb(st.MultWords), mb(st.OpenWords), mb(st.DealWords))
		fmt.Printf("  disputes          %d, eliminated nodes %v\n\n", st.Disputes, sys.E.Eliminated())
		if !ok {
			os.Exit(1)
		}
	}
}
