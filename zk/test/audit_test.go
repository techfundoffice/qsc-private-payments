package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/theQRL/go-qrl/common"
	prover "qsczk"
)

func parseHexU64(t *testing.T, s string) uint64 {
	t.Helper()
	s = strings.TrimPrefix(strings.TrimSpace(s), "0x")
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		t.Fatalf("parseHexU64(%q): %v", s, err)
	}
	return v
}

func TestAuditVerifierConstantsMatchReference(t *testing.T) {
	srcBytes, err := os.ReadFile("../contracts/QSCStarkVerifier.hyp")
	if err != nil {
		t.Fatal(err)
	}
	src := string(srcBytes)

	checkConst := func(name string, want prover.Fp) {
		re := regexp.MustCompile("constant\\s+" + name + "\\s*=\\s*(0x[0-9a-fA-F]+|\\d+)\\s*;")
		m := re.FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("constant %s not found in QSCStarkVerifier.hyp", name)
		}
		var got uint64
		if strings.HasPrefix(m[1], "0x") {
			got = parseHexU64(t, m[1])
		} else {
			v, err := strconv.ParseUint(m[1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			got = v
		}
		if got != uint64(want) {
			t.Fatalf("constant %s mismatch: contract=0x%016x reference=0x%016x", name, got, uint64(want))
		}
	}

	omegaL := prover.RootOfUnity(prover.LogDomain)
	omegaL1 := omegaL.Square()
	omegaL2 := omegaL1.Pow(4)
	omegaL3 := omegaL2.Pow(4)
	s1 := prover.CosetShift.Square()
	s2 := s1.Pow(4)
	s3 := s2.Pow(4)

	checkConst("INV2", prover.Fp((prover.P+1)/2))
	checkConst("TRACE_GEN", prover.TraceGen)
	checkConst("OMEGA_32", prover.Omega32)
	checkConst("OMEGA_L", omegaL)
	checkConst("OMEGA_L1", omegaL1)
	checkConst("OMEGA_L2", omegaL2)
	checkConst("OMEGA_L3", omegaL3)
	checkConst("OMEGA_4", prover.RootOfUnity(2))
	checkConst("COSET_S0", prover.CosetShift)
	checkConst("S1", s1)
	checkConst("S2", s2)
	checkConst("S3", s3)
	checkConst("G_31", prover.TraceGen.Pow(31))
	checkConst("G_32", prover.TraceGen.Pow(32))
	checkConst("G_63", prover.TraceGen.Pow(63))
	checkConst("G_703", prover.TraceGen.Pow(703))
	checkConst("OMEGA32_5", prover.Omega32.Pow(5))

	if omegaL1.Pow(8192) != prover.RootOfUnity(2) {
		t.Fatalf("OMEGA_L1^8192 != OMEGA_4")
	}
	if omegaL2.Pow(2048) != prover.RootOfUnity(2) {
		t.Fatalf("OMEGA_L2^2048 != OMEGA_4")
	}
	if omegaL.Pow(32768) != prover.Fp(prover.P-1) {
		t.Fatalf("OMEGA_L^32768 != -1")
	}

	reExtW := regexp.MustCompile("extW\\s*=\\s*\\[([\\s\\S]*?)\\];")
	mExtW := reExtW.FindStringSubmatch(src)
	if mExtW == nil {
		t.Fatal("extW not found")
	}
	hexRe := regexp.MustCompile("0x[0-9a-fA-F]+")
	extWHexs := hexRe.FindAllString(mExtW[1], -1)
	if len(extWHexs) != 8 {
		t.Fatalf("expected 8 extW values, got %d", len(extWHexs))
	}
	for i, r := range prover.ExtRounds {
		want := prover.Omega32.Pow(uint64(r))
		got := parseHexU64(t, extWHexs[i])
		if got != uint64(want) {
			t.Fatalf("extW[%d] (r=%d) mismatch: got 0x%016x want 0x%016x", i, r, got, uint64(want))
		}
	}

	for col := 0; col < 8; col++ {
		var pat string
		if col < 7 {
			pat = fmt.Sprintf("col == %d\\) c = \\[([^\\]]+)\\]", col)
		} else {
			pat = "else c = \\[([^\\]]+)\\]"
		}
		re := regexp.MustCompile(pat)
		m := re.FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("RCExtPoly col %d not found", col)
		}
		hs := hexRe.FindAllString(m[1], -1)
		if len(hs) != 8 {
			t.Fatalf("RCExtPoly col %d: expected 8 coeffs, got %d", col, len(hs))
		}
		for k := 0; k < 8; k++ {
			got := parseHexU64(t, hs[k])
			want := uint64(prover.RCExtPoly[col][k])
			if got != want {
				t.Fatalf("RCExtPoly[%d][%d] mismatch: got 0x%016x want 0x%016x", col, k, got, want)
			}
		}
	}

	reInt := regexp.MustCompile("function _evalRCInt[\\s\\S]*?uint512\\[22\\] memory c = \\[([\\s\\S]*?)\\];")
	mInt := reInt.FindStringSubmatch(src)
	if mInt == nil {
		t.Fatal("RCIntPoly not found")
	}
	intHs := hexRe.FindAllString(mInt[1], -1)
	if len(intHs) != 22 {
		t.Fatalf("expected 22 RCIntPoly coeffs, got %d", len(intHs))
	}
	for k := 0; k < 22; k++ {
		got := parseHexU64(t, intHs[k])
		want := uint64(prover.RCIntPoly[k])
		if got != want {
			t.Fatalf("RCIntPoly[%d] mismatch: got 0x%016x want 0x%016x", k, got, want)
		}
	}

	poolSrcBytes, err := os.ReadFile("../contracts/QSCNotePoolV2.hyp")
	if err != nil {
		t.Fatal(err)
	}
	poolSrc := string(poolSrcBytes)
	reExtR := regexp.MustCompile("extRound\\(s,\\s*([^\\)]+)\\)")
	extMatches := reExtR.FindAllStringSubmatch(poolSrc, -1)
	if len(extMatches) != 8 {
		t.Fatalf("expected 8 extRound calls in QSCNotePoolV2.hyp, got %d", len(extMatches))
	}
	extRoundIdxs := []int{0, 1, 2, 3, 26, 27, 28, 29}
	for i, m := range extMatches {
		hs := hexRe.FindAllString(m[1], -1)
		if len(hs) != 8 {
			t.Fatalf("extRound %d: expected 8 constants, got %d", i, len(hs))
		}
		r := extRoundIdxs[i]
		for c := 0; c < 8; c++ {
			got := parseHexU64(t, hs[c])
			want := uint64(prover.P2RC[r][c])
			if got != want {
				t.Fatalf("P2RC[%d][%d] mismatch in QSCNotePoolV2: got 0x%016x want 0x%016x", r, c, got, want)
			}
		}
	}
	reIntR := regexp.MustCompile("intRound\\(s,\\s*(0x[0-9a-fA-F]+)\\)")
	intMatches := reIntR.FindAllStringSubmatch(poolSrc, -1)
	if len(intMatches) != 22 {
		t.Fatalf("expected 22 intRound calls in QSCNotePoolV2.hyp, got %d", len(intMatches))
	}
	for i, m := range intMatches {
		r := 4 + i
		got := parseHexU64(t, m[1])
		want := uint64(prover.P2RC[r][0])
		if got != want {
			t.Fatalf("P2RC[%d][0] mismatch in QSCNotePoolV2: got 0x%016x want 0x%016x", r, got, want)
		}
	}

	detD := prover.Fp(1)
	sumInv := prover.Fp(0)
	for i := 1; i <= 8; i++ {
		fi := prover.Fp(uint64(i))
		detD = detD.Mul(fi)
		sumInv = sumInv.Add(fi.Inv())
	}
	detMI := detD.Mul(prover.Fp(1).Add(sumInv))
	if detMI == 0 {
		t.Fatal("M_I is singular!")
	}
	t.Logf("All verifier & Poseidon2 constants verified bit-for-bit; det(M_I) = 0x%x != 0", uint64(detMI))
}

func TestAuditTargetedExploitsOnChain(t *testing.T) {
	e := setupV2(t)

	var ns [3][4]prover.Fp
	var sec [3][4]prover.Fp
	var coms [3][4]prover.Fp
	for i := 0; i < 3; i++ {
		ns[i] = [4]prover.Fp{prover.Fp(100 + uint64(i)), 200, 300, 400}
		sec[i] = [4]prover.Fp{prover.Fp(500 + uint64(i)), 600, 700, 800}
		coms[i] = prover.Poseidon2Hash2(ns[i], sec[i])
		comB := prover.DigestToBytes32(coms[i])
		data, err := e.pabi.Pack("deposit", big.NewInt(0), comB)
		if err != nil {
			t.Fatal(err)
		}
		e.send(e.users[i], &e.pool, qsc(1), data, true)
	}

	tree := buildLocalMerkle(coms[:])
	root := tree.root()
	rootB := prover.DigestToBytes32(root)

	rootCall, _ := e.pabi.Pack("currentRoot", big.NewInt(0))
	rawRoot, err := e.call(e.pool, rootCall)
	if err != nil {
		t.Fatal(err)
	}
	var onChainRoot [32]byte
	if err := e.pabi.UnpackIntoInterface(&onChainRoot, "currentRoot", rawRoot); err != nil {
		t.Fatal(err)
	}
	if onChainRoot != rootB {
		t.Fatalf("root mismatch: local=%x chain=%x", rootB, onChainRoot)
	}

	sibs, bits := tree.path(1)
	nh := prover.Poseidon2Hash2(prover.DomainNullifier, ns[1])
	var poolAddr, recAddr [64]byte
	copy(poolAddr[:], e.pool.Bytes())
	recAddr = e.users[4].GetAddress()

	pub := &prover.PublicInputs{
		ChainID:       e.chainID,
		PoolAddress:   poolAddr,
		Pool:          0,
		Root:          root,
		NullifierHash: nh,
		Recipient:     recAddr,
		Fee:           0,
	}
	wit := &prover.Witness{
		NullifierSecret: ns[1],
		Secret:          sec[1],
		Siblings:        sibs,
		PathBits:        bits,
	}
	validProof, err := prover.Prove(pub, wit)
	if err != nil {
		t.Fatal(err)
	}
	validBytes := validProof.MarshalBinary()

	callVerify := func(chainId uint64, poolA common.Address, poolIdx uint64, rt, nhB [32]byte, rec common.Address, fee uint64, pb []byte) bool {
		data, err := e.vabi.Pack("verifyProof",
			new(big.Int).SetUint64(chainId), poolA, new(big.Int).SetUint64(poolIdx),
			rt, nhB, rec, new(big.Int).SetUint64(fee), pb)
		if err != nil {
			t.Fatal(err)
		}
		res, err := e.call(e.verifier, data)
		if err != nil {
			return false
		}
		var ok bool
		if err := e.vabi.UnpackIntoInterface(&ok, "verifyProof", res); err != nil {
			return false
		}
		return ok
	}

	nhB := prover.DigestToBytes32(nh)

	if !callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, validBytes) {
		t.Fatal("valid proof unexpectedly rejected")
	}

	// Exploit 1: Non-member leaf
	badWit := *wit
	badWit.Secret[0] = badWit.Secret[0].Add(1)
	if _, err := prover.Prove(pub, &badWit); err == nil {
		t.Fatal("prover unexpectedly succeeded for non-member leaf!")
	}
	fakeTree := buildLocalMerkle([][4]prover.Fp{prover.Poseidon2Hash2(ns[1], badWit.Secret)})
	fakeSibs, fakeBits := fakeTree.path(0)
	fakePub := *pub
	fakePub.Root = fakeTree.root()
	fakeWit := prover.Witness{NullifierSecret: ns[1], Secret: badWit.Secret, Siblings: fakeSibs, PathBits: fakeBits}
	fakeProof, err := prover.Prove(&fakePub, &fakeWit)
	if err != nil {
		t.Fatal(err)
	}
	if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, fakeProof.MarshalBinary()) {
		t.Fatal("EXPLOIT: non-member proof accepted against real root!")
	}
	wBadRoot, _ := e.pabi.Pack("withdraw", big.NewInt(0), prover.DigestToBytes32(fakePub.Root), nhB, e.users[4].GetAddress(), big.NewInt(0), fakeProof.MarshalBinary())
	e.send(e.users[5], &e.pool, big.NewInt(0), wBadRoot, false)

	// Exploit 2: Wrong nullifier
	wrongNH := nh
	wrongNH[0] = wrongNH[0].Add(1)
	wrongNHPub := *pub
	wrongNHPub.NullifierHash = wrongNH
	if _, err := prover.Prove(&wrongNHPub, wit); err == nil {
		t.Fatal("prover unexpectedly succeeded with wrong nullifierHash!")
	}
	if callVerify(e.chainID, e.pool, 0, rootB, prover.DigestToBytes32(wrongNH), e.users[4].GetAddress(), 0, validBytes) {
		t.Fatal("EXPLOIT: valid proof accepted with wrong nullifierHash!")
	}

	// Exploit 3: Reused trace/proof with different recipient (front-running)
	if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[5].GetAddress(), 0, validBytes) {
		t.Fatal("EXPLOIT: proof accepted with substituted recipient!")
	}
	wFrontRun, _ := e.pabi.Pack("withdraw", big.NewInt(0), rootB, nhB, e.users[5].GetAddress(), big.NewInt(0), validBytes)
	e.send(e.users[5], &e.pool, big.NewInt(0), wFrontRun, false)

	// Exploit 4: Cross-chain / cross-pool / wrong-poolAddr / wrong-fee replay
	if callVerify(e.chainID+1, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, validBytes) {
		t.Fatal("EXPLOIT: proof accepted on wrong chainId!")
	}
	if callVerify(e.chainID, e.verifier, 0, rootB, nhB, e.users[4].GetAddress(), 0, validBytes) {
		t.Fatal("EXPLOIT: proof accepted on wrong poolAddress!")
	}
	if callVerify(e.chainID, e.pool, 1, rootB, nhB, e.users[4].GetAddress(), 0, validBytes) {
		t.Fatal("EXPLOIT: proof accepted on wrong pool index!")
	}
	if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 1, validBytes) {
		t.Fatal("EXPLOIT: proof accepted with wrong fee!")
	}

	// Exploit 5: Non-canonical field element injection (value = P)
	nonCanonOffsets := []struct {
		name string
		off  int
	}{
		{"DeepTraceZ[0]", 128},
		{"DeepTraceGZ[0]", 336},
		{"DeepQuotZ[0]", 544},
		{"FinalPoly[0]", 608},
		{"TraceLeaves[0]", 1640},
		{"QuotLeaves[0]", 9128},
		{"Fri1Leaves[0]", 13736},
		{"Fri2Leaves[0]", 16040},
	}
	for _, tc := range nonCanonOffsets {
		mut := bytes.Clone(validBytes)
		binary.BigEndian.PutUint64(mut[tc.off:tc.off+8], prover.P)
		if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, mut) {
			t.Fatalf("EXPLOIT: non-canonical Fp accepted at %s!", tc.name)
		}
	}

	// Exploit 6: Tampered PoW nonce
	mutPow := bytes.Clone(validBytes)
	mutPow[1632+7] ^= 1
	if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, mutPow) {
		t.Fatal("EXPLOIT: tampered PoW nonce accepted!")
	}

	// Exploit 7: Tampered FinalPoly coefficient
	mutFP := bytes.Clone(validBytes)
	v0 := binary.BigEndian.Uint64(mutFP[608:616])
	binary.BigEndian.PutUint64(mutFP[608:616], (v0+1)%prover.P)
	if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, mutFP) {
		t.Fatal("EXPLOIT: tampered FinalPoly accepted!")
	}

	// Exploit 8: Trailing byte / truncated proof
	if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, append(bytes.Clone(validBytes), 0x00)) {
		t.Fatal("EXPLOIT: proof with trailing byte accepted!")
	}
	if callVerify(e.chainID, e.pool, 0, rootB, nhB, e.users[4].GetAddress(), 0, validBytes[:len(validBytes)-1]) {
		t.Fatal("EXPLOIT: truncated proof accepted!")
	}

	// Valid relayed withdrawal succeeds
	wOK, _ := e.pabi.Pack("withdraw", big.NewInt(0), rootB, nhB, e.users[4].GetAddress(), big.NewInt(0), validBytes)
	rcpt := e.send(e.users[5], &e.pool, big.NewInt(0), wOK, true)
	t.Logf("All 8 targeted exploit classes REJECTED; valid relayed withdrawal succeeded (gas=%d)", rcpt.GasUsed)

	// Double-spend rejected
	e.send(e.users[5], &e.pool, big.NewInt(0), wOK, false)
}

type localMerkle struct {
	levels [][][4]prover.Fp
	zeros  [20][4]prover.Fp
}

func buildLocalMerkle(leaves [][4]prover.Fp) *localMerkle {
	m := &localMerkle{}
	cur := prover.EmptyLeaf
	for i := 0; i < 20; i++ {
		m.zeros[i] = cur
		cur = prover.Poseidon2Hash2(cur, cur)
	}
	m.levels = make([][][4]prover.Fp, 21)
	m.levels[0] = append([][4]prover.Fp(nil), leaves...)
	for lvl := 0; lvl < 20; lvl++ {
		prev := m.levels[lvl]
		n := (len(prev) + 1) / 2
		if n == 0 {
			n = 1
		}
		next := make([][4]prover.Fp, n)
		for i := 0; i < n; i++ {
			l := m.zeros[lvl]
			if 2*i < len(prev) {
				l = prev[2*i]
			}
			r := m.zeros[lvl]
			if 2*i+1 < len(prev) {
				r = prev[2*i+1]
			}
			next[i] = prover.Poseidon2Hash2(l, r)
		}
		m.levels[lvl+1] = next
	}
	return m
}

func (m *localMerkle) root() [4]prover.Fp {
	return m.levels[20][0]
}

func (m *localMerkle) path(idx int) ([20][4]prover.Fp, [20]uint8) {
	var sibs [20][4]prover.Fp
	var bits [20]uint8
	cur := idx
	for lvl := 0; lvl < 20; lvl++ {
		bits[lvl] = uint8(cur & 1)
		sibIdx := cur ^ 1
		if sibIdx < len(m.levels[lvl]) {
			sibs[lvl] = m.levels[lvl][sibIdx]
		} else {
			sibs[lvl] = m.zeros[lvl]
		}
		cur >>= 1
	}
	return sibs, bits
}
