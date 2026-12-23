package prover

import (
	"math/big"
	"math/rand"
	"testing"
	"time"
)

func TestGoldilocksField(t *testing.T) {
	pBig := new(big.Int).SetUint64(P)
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 10000; i++ {
		a := Fp(rng.Uint64() % P)
		b := Fp(rng.Uint64() % P)
		got := a.Mul(b)
		want := new(big.Int).Mul(new(big.Int).SetUint64(uint64(a)), new(big.Int).SetUint64(uint64(b)))
		want.Mod(want, pBig)
		if uint64(got) != want.Uint64() {
			t.Fatalf("mul mismatch: %x * %x = %x, want %x", a, b, got, want.Uint64())
		}
		if a != 0 && a.Mul(a.Inv()) != 1 {
			t.Fatalf("inv mismatch for %x", a)
		}
	}
	// Edge cases: (P-1)*(P-1) == 1
	pm1 := Fp(P - 1)
	if pm1.Mul(pm1) != 1 {
		t.Fatalf("(P-1)^2 != 1: got %x", pm1.Mul(pm1))
	}
	// Fp2 inv
	for i := 0; i < 1000; i++ {
		x := Fp2{Fp(rng.Uint64() % P), Fp(rng.Uint64() % P)}
		if !x.IsZero() && x.Mul(x.Inv()) != Fp2One() {
			t.Fatalf("Fp2 inv mismatch")
		}
	}
}

func makeSampleInstance(seed int64) (*PublicInputs, *Witness) {
	rng := rand.New(rand.NewSource(seed))
	var w Witness
	for i := 0; i < 4; i++ {
		w.NullifierSecret[i] = Fp(rng.Uint64() % P)
		w.Secret[i] = Fp(rng.Uint64() % P)
	}
	cur := ComputeCommitment(w.NullifierSecret, w.Secret)
	for lvl := 0; lvl < MerkleDepth; lvl++ {
		for j := 0; j < 4; j++ {
			w.Siblings[lvl][j] = Fp(rng.Uint64() % P)
		}
		w.PathBits[lvl] = uint8(rng.Intn(2))
		if w.PathBits[lvl] == 0 {
			cur = Poseidon2Hash2(cur, w.Siblings[lvl])
		} else {
			cur = Poseidon2Hash2(w.Siblings[lvl], cur)
		}
	}
	pub := &PublicInputs{
		ChainID:       7217,
		Pool:          0,
		Root:          cur,
		NullifierHash: ComputeNullifierHash(w.NullifierSecret),
		Fee:           0,
	}
	pub.PoolAddress[0] = 0xAA
	pub.Recipient[63] = 0xBB
	return pub, &w
}

func TestStarkProveAndVerify(t *testing.T) {
	pub, w := makeSampleInstance(1337)

	t0 := time.Now()
	proof, err := Prove(pub, w)
	proveDur := time.Since(t0)
	if err != nil {
		t.Fatalf("Prove failed: %v", err)
	}

	raw := proof.MarshalBinary()
	t.Logf("Prove time: %v | Proof size: %d bytes (%.2f KB) | Multi-proof hashes: T=%d Q=%d F1=%d F2=%d",
		proveDur, len(raw), float64(len(raw))/1024.0,
		len(proof.TraceProof), len(proof.QuotProof), len(proof.Fri1Proof), len(proof.Fri2Proof))

	decoded, err := UnmarshalProof(raw)
	if err != nil {
		t.Fatalf("UnmarshalProof failed: %v", err)
	}

	t1 := time.Now()
	if err := Verify(pub, decoded); err != nil {
		t.Fatalf("Verify valid proof failed: %v", err)
	}
	t.Logf("Verify time (Go): %v", time.Since(t1))

	// Negative tests:
	// 1. Changed recipient
	pubBadRec := *pub
	pubBadRec.Recipient[63] ^= 1
	if err := Verify(&pubBadRec, decoded); err == nil {
		t.Fatal("accepted proof with changed recipient")
	}

	// 2. Changed pool / denomination
	pubBadPool := *pub
	pubBadPool.Pool = 1
	if err := Verify(&pubBadPool, decoded); err == nil {
		t.Fatal("accepted proof with changed pool")
	}

	// 3. Changed root
	pubBadRoot := *pub
	pubBadRoot.Root[0] = pubBadRoot.Root[0].Add(1)
	if err := Verify(&pubBadRoot, decoded); err == nil {
		t.Fatal("accepted proof with changed root")
	}

	// 4. Changed nullifierHash
	pubBadNH := *pub
	pubBadNH.NullifierHash[0] = pubBadNH.NullifierHash[0].Add(1)
	if err := Verify(&pubBadNH, decoded); err == nil {
		t.Fatal("accepted proof with changed nullifierHash")
	}

	// 5. Fuzz 100 random byte flips across the entire proof
	rng := rand.New(rand.NewSource(999))
	for i := 0; i < 100; i++ {
		mut := make([]byte, len(raw))
		copy(mut, raw)
		pos := rng.Intn(len(mut))
		mut[pos] ^= byte(1 + rng.Intn(255))
		if p2, err := UnmarshalProof(mut); err == nil {
			if err := Verify(pub, p2); err == nil {
				t.Fatalf("fuzz iter %d: accepted proof with mutated byte at offset %d", i, pos)
			}
		}
	}
}
