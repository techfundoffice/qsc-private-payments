package prover

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	FinalPolyDeg = 64 // final polynomial has 64 Fp2 coefficients
	Layer0Pairs  = DomainSize / 2     // 32768
	Layer1Quads  = (DomainSize / 2) / 4 // 8192
	Layer2Quads  = Layer1Quads / 4    // 2048
)

// Proof holds a complete post-quantum STARK proof for a private withdrawal.
type Proof struct {
	TraceRoot    [32]byte
	QuotientRoot [32]byte
	FriRoot1     [32]byte
	FriRoot2     [32]byte

	DeepTraceZ   [NumCols]Fp2
	DeepTraceGZ  [NumCols]Fp2
	DeepQuotZ    [NumQuots]Fp2
	FinalPoly    [FinalPolyDeg]Fp2
	PoWNonce     uint64

	// Opened leaves for each of the NumQueries queries (deduplicated by sorted unique index in wire format,
	// stored per-query in struct for clarity, or directly per-unique-index).
	// To keep Hyperion verifier simple and compact, we store per-query opened leaves + deduplicated multi-proofs!
	TraceLeaves [NumQueries][2 * NumCols]Fp     // pair {x, -x} of 13 Fp each
	QuotLeaves  [NumQueries][2 * NumQuots]Fp2   // pair {x, -x} of 4 Fp2 each
	Fri1Leaves  [NumQueries][4]Fp2              // quad coset of 4 Fp2
	Fri2Leaves  [NumQueries][4]Fp2              // quad coset of 4 Fp2

	TraceProof [][32]byte
	QuotProof  [][32]byte
	Fri1Proof  [][32]byte
	Fri2Proof  [][32]byte
}

func initTranscript(pub *PublicInputs) *Transcript {
	tr := NewTranscript("QSC-NotePool-V2-STARK-v1")
	tr.AbsorbUint64(pub.ChainID)
	tr.AbsorbBytes(pub.PoolAddress[:])
	tr.AbsorbUint64(pub.Pool)
	rootB := DigestToBytes32(pub.Root)
	tr.AbsorbBytes32(rootB)
	nhB := DigestToBytes32(pub.NullifierHash)
	tr.AbsorbBytes32(nhB)
	tr.AbsorbBytes(pub.Recipient[:])
	tr.AbsorbUint64(pub.Fee)
	return tr
}

func hashTracePair(a, b [NumCols]Fp) [32]byte {
	var buf [2 * NumCols * 8]byte
	for i := 0; i < NumCols; i++ {
		binary.BigEndian.PutUint64(buf[i*8:(i+1)*8], uint64(a[i]))
	}
	for i := 0; i < NumCols; i++ {
		off := (NumCols + i) * 8
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(b[i]))
	}
	return Keccak256(buf[:])
}

func hashQuotPair(a, b [NumQuots]Fp2) [32]byte {
	var buf [2 * NumQuots * 16]byte
	for i := 0; i < NumQuots; i++ {
		off := i * 16
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(a[i].C0))
		binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(a[i].C1))
	}
	for i := 0; i < NumQuots; i++ {
		off := (NumQuots + i) * 16
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(b[i].C0))
		binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(b[i].C1))
	}
	return Keccak256(buf[:])
}

func hashFriQuad(q [4]Fp2) [32]byte {
	var buf [4 * 16]byte
	for i := 0; i < 4; i++ {
		off := i * 16
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(q[i].C0))
		binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(q[i].C1))
	}
	return Keccak256(buf[:])
}

// fold2 folds f(x) and f(-x) with challenge gamma into f'(x^2).
func fold2(fx, fNegX Fp2, inv2X Fp, gamma Fp2) Fp2 {
	// f'(x^2) = (f(x) + f(-x))/2 + gamma * (f(x) - f(-x))/(2*x)
	inv2 := Fp((P + 1) / 2)
	even := fx.Add(fNegX).MulFp(inv2)
	odd := fx.Sub(fNegX).MulFp(inv2X)
	return even.Add(gamma.Mul(odd))
}

// fold4 folds quad coset {f(y), f(i*y), f(-y), f(-i*y)} with challenge gamma into f''(y^4).
func fold4(q [4]Fp2, y Fp, omega4 Fp, gamma Fp2) Fp2 {
	inv2 := Fp((P + 1) / 2)
	invY := y.Inv()
	inv2Y := inv2.Mul(invY)
	inv2IY := inv2Y.Mul(omega4.Neg()) // 1/(i) = -i since i^2 = -1
	g0 := fold2(q[0], q[2], inv2Y, gamma)
	g1 := fold2(q[1], q[3], inv2IY, gamma)
	inv2Y2 := inv2.Mul(invY.Square())
	return fold2(g0, g1, inv2Y2, gamma.Square())
}

// Prove generates a complete STARK proof for (pub, w).
func Prove(pub *PublicInputs, w *Witness) (*Proof, error) {
	// 1. Build trace & blind each column
	tr := BuildTrace(w)
	var tracePolys [NumCols][]Fp
	var traceLDE [NumCols][]Fp
	for c := 0; c < NumCols; c++ {
		tracePolys[c] = BlindTracePoly(tr[c][:])
		traceLDE[c] = CosetEvalFp(tracePolys[c], DomainSize, CosetShift)
	}

	// 2. Commit trace pairs {x_j, x_{j+L/2}} in Merkle tree of 32768 leaves
	traceLeafHashes := make([][32]byte, Layer0Pairs)
	for j := 0; j < Layer0Pairs; j++ {
		var a, b [NumCols]Fp
		for c := 0; c < NumCols; c++ {
			a[c] = traceLDE[c][j]
			b[c] = traceLDE[c][j+Layer0Pairs]
		}
		traceLeafHashes[j] = hashTracePair(a, b)
	}
	traceTree := NewMerkleTree(traceLeafHashes)

	// 3. Fiat-Shamir: absorb traceRoot -> squeeze alpha
	fs := initTranscript(pub)
	fs.AbsorbBytes32(traceTree.Root())
	alpha := fs.SqueezeFp2()

	// 4. Evaluate combined quotient Q(X) on EvalSize = 8192 sub-coset (stride 8 in traceLDE)
	// Sub-coset point k is CosetShift * omega_8192^k = traceLDE index 8*k.
	// g * x = TraceGen * x = omega_1024 * x = omega_8192^8 * x -> sub-coset index (k + 8) % 8192.
	omegaEval := RootOfUnity(LogEval)
	qEvals := make([]Fp2, EvalSize)
	x := CosetShift
	for k := 0; k < EvalSize; k++ {
		idxCur := k * 8
		idxNxt := ((k + 8) % EvalSize) * 8
		var cur, nxt [NumCols]Fp2
		for c := 0; c < NumCols; c++ {
			cur[c] = Fp2FromFp(traceLDE[c][idxCur])
			nxt[c] = Fp2FromFp(traceLDE[c][idxNxt])
		}
		qEvals[k] = EvalCombinedConstraintAt(cur, nxt, Fp2FromFp(x), alpha, pub)
		x = x.Mul(omegaEval)
	}

	// Interpolate Q(X) -> 8192 coefficients, split into 4 chunks of 2048
	qCoeffs := CosetInterpolateFp2(qEvals, CosetShift)
	var quotPolys [NumQuots][]Fp2
	var quotLDE [NumQuots][]Fp2
	for k := 0; k < NumQuots; k++ {
		quotPolys[k] = qCoeffs[k*QuotDegree : (k+1)*QuotDegree]
		quotLDE[k] = CosetEvalFp2(quotPolys[k], DomainSize, CosetShift)
	}

	// 5. Commit quotient pairs in Merkle tree of 32768 leaves
	quotLeafHashes := make([][32]byte, Layer0Pairs)
	for j := 0; j < Layer0Pairs; j++ {
		var a, b [NumQuots]Fp2
		for k := 0; k < NumQuots; k++ {
			a[k] = quotLDE[k][j]
			b[k] = quotLDE[k][j+Layer0Pairs]
		}
		quotLeafHashes[j] = hashQuotPair(a, b)
	}
	quotTree := NewMerkleTree(quotLeafHashes)

	// 6. Absorb quotientRoot -> squeeze DEEP point z in Fp2  Fp
	fs.AbsorbBytes32(quotTree.Root())
	z := fs.SqueezeFp2NonBase()
	gz := z.MulFp(TraceGen)

	// 7. Compute DEEP evaluations
	var deepTraceZ, deepTraceGZ [NumCols]Fp2
	for c := 0; c < NumCols; c++ {
		deepTraceZ[c] = EvalPolyFp(tracePolys[c], z)
		deepTraceGZ[c] = EvalPolyFp(tracePolys[c], gz)
	}
	var deepQuotZ [NumQuots]Fp2
	for k := 0; k < NumQuots; k++ {
		deepQuotZ[k] = EvalPolyFp2(quotPolys[k], z)
	}

	// Sanity check DEEP identity
	lhs := EvalCombinedConstraintAt(deepTraceZ, deepTraceGZ, z, alpha, pub)
	z2N := z.Pow(QuotDegree)
	rhs := deepQuotZ[0].Add(z2N.Mul(deepQuotZ[1].Add(z2N.Mul(deepQuotZ[2].Add(z2N.Mul(deepQuotZ[3]))))))
	if lhs != rhs {
		return nil, errors.New("internal prover error: DEEP identity mismatch")
	}

	// 8. Absorb DEEP evaluations -> squeeze beta, gamma0
	for c := 0; c < NumCols; c++ {
		fs.AbsorbFp2(deepTraceZ[c])
	}
	for c := 0; c < NumCols; c++ {
		fs.AbsorbFp2(deepTraceGZ[c])
	}
	for k := 0; k < NumQuots; k++ {
		fs.AbsorbFp2(deepQuotZ[k])
	}
	beta := fs.SqueezeFp2()
	gamma0 := fs.SqueezeFp2()

	// Precompute beta powers (30 terms)
	var bPow [2*NumCols + NumQuots]Fp2
	bPow[0] = Fp2One()
	for i := 1; i < len(bPow); i++ {
		bPow[i] = bPow[i-1].Mul(beta)
	}

	// 9. Compute DEEP composition polynomial on D (size 65536)
	omegaL := RootOfUnity(LogDomain)
	xs := make([]Fp, DomainSize)
	denomZ := make([]Fp2, DomainSize)
	denomGZ := make([]Fp2, DomainSize)
	curX := CosetShift
	for j := 0; j < DomainSize; j++ {
		xs[j] = curX
		xF2 := Fp2FromFp(curX)
		denomZ[j] = xF2.Sub(z)
		denomGZ[j] = xF2.Sub(gz)
		curX = curX.Mul(omegaL)
	}
	invDenomZ := BatchInvFp2(denomZ)
	invDenomGZ := BatchInvFp2(denomGZ)

	layer0 := make([]Fp2, DomainSize)
	for j := 0; j < DomainSize; j++ {
		numZ := Fp2Zero()
		numGZ := Fp2Zero()
		for c := 0; c < NumCols; c++ {
			v := Fp2FromFp(traceLDE[c][j])
			numZ = numZ.Add(bPow[c].Mul(v.Sub(deepTraceZ[c])))
			numGZ = numGZ.Add(bPow[NumCols+c].Mul(v.Sub(deepTraceGZ[c])))
		}
		for k := 0; k < NumQuots; k++ {
			numZ = numZ.Add(bPow[2*NumCols+k].Mul(quotLDE[k][j].Sub(deepQuotZ[k])))
		}
		layer0[j] = numZ.Mul(invDenomZ[j]).Add(numGZ.Mul(invDenomGZ[j]))
	}

	// 10. FRI Layer 0 -> Layer 1 (fold factor 2: 65536 -> 32768)
	inv2 := Fp((P + 1) / 2)
	layer1 := make([]Fp2, Layer0Pairs)
	invXs := make([]Fp, Layer0Pairs)
	// Batch invert xs[0..Layer0Pairs-1]
	{
		pref := make([]Fp, Layer0Pairs)
		pref[0] = xs[0]
		for j := 1; j < Layer0Pairs; j++ {
			pref[j] = pref[j-1].Mul(xs[j])
		}
		inv := pref[Layer0Pairs-1].Inv()
		for j := Layer0Pairs - 1; j > 0; j-- {
			invXs[j] = inv.Mul(pref[j-1])
			inv = inv.Mul(xs[j])
		}
		invXs[0] = inv
	}
	for j := 0; j < Layer0Pairs; j++ {
		layer1[j] = fold2(layer0[j], layer0[j+Layer0Pairs], inv2.Mul(invXs[j]), gamma0)
	}

	// Commit Layer 1 as 8192 quad-cosets
	fri1LeafHashes := make([][32]byte, Layer1Quads)
	for k := 0; k < Layer1Quads; k++ {
		q := [4]Fp2{layer1[k], layer1[k+Layer1Quads], layer1[k+2*Layer1Quads], layer1[k+3*Layer1Quads]}
		fri1LeafHashes[k] = hashFriQuad(q)
	}
	fri1Tree := NewMerkleTree(fri1LeafHashes)
	fs.AbsorbBytes32(fri1Tree.Root())
	gamma1 := fs.SqueezeFp2()

	// 11. FRI Layer 1 -> Layer 2 (fold factor 4: 32768 -> 8192)
	omega4 := RootOfUnity(2) // primitive 4th root of unity
	s1 := CosetShift.Square()
	omegaL1 := omegaL.Square()
	layer2 := make([]Fp2, Layer1Quads)
	y := s1
	for k := 0; k < Layer1Quads; k++ {
		q := [4]Fp2{layer1[k], layer1[k+Layer1Quads], layer1[k+2*Layer1Quads], layer1[k+3*Layer1Quads]}
		layer2[k] = fold4(q, y, omega4, gamma1)
		y = y.Mul(omegaL1)
	}

	// Commit Layer 2 as 2048 quad-cosets
	fri2LeafHashes := make([][32]byte, Layer2Quads)
	for k := 0; k < Layer2Quads; k++ {
		q := [4]Fp2{layer2[k], layer2[k+Layer2Quads], layer2[k+2*Layer2Quads], layer2[k+3*Layer2Quads]}
		fri2LeafHashes[k] = hashFriQuad(q)
	}
	fri2Tree := NewMerkleTree(fri2LeafHashes)
	fs.AbsorbBytes32(fri2Tree.Root())
	gamma2 := fs.SqueezeFp2()

	// 12. FRI Layer 2 -> Final layer (fold factor 4: 8192 -> 2048, degree < 64)
	s2 := s1.Pow(4)
	omegaL2 := omegaL1.Pow(4)
	finalLayer := make([]Fp2, Layer2Quads)
	y = s2
	for k := 0; k < Layer2Quads; k++ {
		q := [4]Fp2{layer2[k], layer2[k+Layer2Quads], layer2[k+2*Layer2Quads], layer2[k+3*Layer2Quads]}
		finalLayer[k] = fold4(q, y, omega4, gamma2)
		y = y.Mul(omegaL2)
	}

	// Interpolate final polynomial on s3 * <omega_2048>
	s3 := s2.Pow(4)
	finalCoeffs := CosetInterpolateFp2(finalLayer, s3)
	// Verify all coefficients >= FinalPolyDeg are zero!
	for i := FinalPolyDeg; i < len(finalCoeffs); i++ {
		if !finalCoeffs[i].IsZero() {
			return nil, fmt.Errorf("internal prover error: final poly coeff %d non-zero", i)
		}
	}
	var finalPoly [FinalPolyDeg]Fp2
	copy(finalPoly[:], finalCoeffs[:FinalPolyDeg])

	for i := 0; i < FinalPolyDeg; i++ {
		fs.AbsorbFp2(finalPoly[i])
	}

	// 13. PoW Grinding + Query sampling
	powNonce := fs.GrindPoW(PoWBits)
	queryIdxs := fs.SqueezeQueryIndices(NumQueries, Layer0Pairs)

	// 14. Assemble openings and deduplicated Merkle multi-proofs
	proof := &Proof{
		TraceRoot:    traceTree.Root(),
		QuotientRoot: quotTree.Root(),
		FriRoot1:     fri1Tree.Root(),
		FriRoot2:     fri2Tree.Root(),
		DeepTraceZ:   deepTraceZ,
		DeepTraceGZ:  deepTraceGZ,
		DeepQuotZ:    deepQuotZ,
		FinalPoly:    finalPoly,
		PoWNonce:     powNonce,
	}

	idx1 := make([]int, NumQueries)
	idx2 := make([]int, NumQueries)
	for qi, idx := range queryIdxs {
		for c := 0; c < NumCols; c++ {
			proof.TraceLeaves[qi][c] = traceLDE[c][idx]
			proof.TraceLeaves[qi][NumCols+c] = traceLDE[c][idx+Layer0Pairs]
		}
		for k := 0; k < NumQuots; k++ {
			proof.QuotLeaves[qi][k] = quotLDE[k][idx]
			proof.QuotLeaves[qi][NumQuots+k] = quotLDE[k][idx+Layer0Pairs]
		}
		k1 := idx % Layer1Quads
		idx1[qi] = k1
		proof.Fri1Leaves[qi] = [4]Fp2{
			layer1[k1], layer1[k1+Layer1Quads], layer1[k1+2*Layer1Quads], layer1[k1+3*Layer1Quads],
		}
		k2 := k1 % Layer2Quads
		idx2[qi] = k2
		proof.Fri2Leaves[qi] = [4]Fp2{
			layer2[k2], layer2[k2+Layer2Quads], layer2[k2+2*Layer2Quads], layer2[k2+3*Layer2Quads],
		}
	}

	proof.TraceProof = traceTree.OpenMulti(queryIdxs)
	proof.QuotProof = quotTree.OpenMulti(queryIdxs)
	proof.Fri1Proof = fri1Tree.OpenMulti(idx1)
	proof.Fri2Proof = fri2Tree.OpenMulti(idx2)

	return proof, nil
}

// Verify checks a STARK proof against PublicInputs (Go reference verifier).
func Verify(pub *PublicInputs, p *Proof) error {
	// 1. Replay Fiat-Shamir transcript
	fs := initTranscript(pub)
	fs.AbsorbBytes32(p.TraceRoot)
	alpha := fs.SqueezeFp2()

	fs.AbsorbBytes32(p.QuotientRoot)
	z := fs.SqueezeFp2NonBase()
	gz := z.MulFp(TraceGen)

	// 2. Check DEEP algebraic identity at z
	lhs := EvalCombinedConstraintAt(p.DeepTraceZ, p.DeepTraceGZ, z, alpha, pub)
	z2N := z.Pow(QuotDegree)
	rhs := p.DeepQuotZ[0].Add(z2N.Mul(p.DeepQuotZ[1].Add(z2N.Mul(p.DeepQuotZ[2].Add(z2N.Mul(p.DeepQuotZ[3]))))))
	if lhs != rhs {
		return errors.New("DEEP identity failed")
	}

	for c := 0; c < NumCols; c++ {
		fs.AbsorbFp2(p.DeepTraceZ[c])
	}
	for c := 0; c < NumCols; c++ {
		fs.AbsorbFp2(p.DeepTraceGZ[c])
	}
	for k := 0; k < NumQuots; k++ {
		fs.AbsorbFp2(p.DeepQuotZ[k])
	}
	beta := fs.SqueezeFp2()
	gamma0 := fs.SqueezeFp2()

	fs.AbsorbBytes32(p.FriRoot1)
	gamma1 := fs.SqueezeFp2()

	fs.AbsorbBytes32(p.FriRoot2)
	gamma2 := fs.SqueezeFp2()

	for i := 0; i < FinalPolyDeg; i++ {
		fs.AbsorbFp2(p.FinalPoly[i])
	}

	// 3. Check PoW
	if !fs.CheckPoW(p.PoWNonce, PoWBits) {
		return errors.New("PoW check failed")
	}
	fs.AbsorbUint64(p.PoWNonce)
	queryIdxs := fs.SqueezeQueryIndices(NumQueries, Layer0Pairs)

	// 4. Verify all 4 Merkle multi-proofs
	traceHashes := make([][32]byte, NumQueries)
	quotHashes := make([][32]byte, NumQueries)
	fri1Hashes := make([][32]byte, NumQueries)
	fri2Hashes := make([][32]byte, NumQueries)
	idx1 := make([]int, NumQueries)
	idx2 := make([]int, NumQueries)

	for qi, idx := range queryIdxs {
		var ta, tb [NumCols]Fp
		copy(ta[:], p.TraceLeaves[qi][0:NumCols])
		copy(tb[:], p.TraceLeaves[qi][NumCols:2*NumCols])
		traceHashes[qi] = hashTracePair(ta, tb)

		var qa, qb [NumQuots]Fp2
		copy(qa[:], p.QuotLeaves[qi][0:NumQuots])
		copy(qb[:], p.QuotLeaves[qi][NumQuots:2*NumQuots])
		quotHashes[qi] = hashQuotPair(qa, qb)

		k1 := idx % Layer1Quads
		idx1[qi] = k1
		fri1Hashes[qi] = hashFriQuad(p.Fri1Leaves[qi])

		k2 := k1 % Layer2Quads
		idx2[qi] = k2
		fri2Hashes[qi] = hashFriQuad(p.Fri2Leaves[qi])
	}

	if !VerifyMulti(p.TraceRoot, LogDomain-1, queryIdxs, traceHashes, p.TraceProof) {
		return errors.New("trace Merkle proof failed")
	}
	if !VerifyMulti(p.QuotientRoot, LogDomain-1, queryIdxs, quotHashes, p.QuotProof) {
		return errors.New("quotient Merkle proof failed")
	}
	if !VerifyMulti(p.FriRoot1, 13, idx1, fri1Hashes, p.Fri1Proof) {
		return errors.New("FRI layer 1 Merkle proof failed")
	}
	if !VerifyMulti(p.FriRoot2, 11, idx2, fri2Hashes, p.Fri2Proof) {
		return errors.New("FRI layer 2 Merkle proof failed")
	}

	// 5. Verify DEEP composition & FRI folding consistency for every query
	var bPow [2*NumCols + NumQuots]Fp2
	bPow[0] = Fp2One()
	for i := 1; i < len(bPow); i++ {
		bPow[i] = bPow[i-1].Mul(beta)
	}

	omegaL := RootOfUnity(LogDomain)
	omegaL1 := omegaL.Square()
	omegaL2 := omegaL1.Pow(4)
	omegaL3 := omegaL2.Pow(4)
	omega4 := RootOfUnity(2)
	s1 := CosetShift.Square()
	s2 := s1.Pow(4)
	s3 := s2.Pow(4)
	inv2 := Fp((P + 1) / 2)

	evalDeep := func(x Fp, trVals []Fp, qVals []Fp2) Fp2 {
		xF2 := Fp2FromFp(x)
		numZ := Fp2Zero()
		numGZ := Fp2Zero()
		for c := 0; c < NumCols; c++ {
			v := Fp2FromFp(trVals[c])
			numZ = numZ.Add(bPow[c].Mul(v.Sub(p.DeepTraceZ[c])))
			numGZ = numGZ.Add(bPow[NumCols+c].Mul(v.Sub(p.DeepTraceGZ[c])))
		}
		for k := 0; k < NumQuots; k++ {
			numZ = numZ.Add(bPow[2*NumCols+k].Mul(qVals[k].Sub(p.DeepQuotZ[k])))
		}
		return numZ.Mul(xF2.Sub(z).Inv()).Add(numGZ.Mul(xF2.Sub(gz).Inv()))
	}

	for qi, idx := range queryIdxs {
		x := CosetShift.Mul(omegaL.Pow(uint64(idx)))
		vPos := evalDeep(x, p.TraceLeaves[qi][0:NumCols], p.QuotLeaves[qi][0:NumQuots])
		vNeg := evalDeep(x.Neg(), p.TraceLeaves[qi][NumCols:2*NumCols], p.QuotLeaves[qi][NumQuots:2*NumQuots])
		f1Val := fold2(vPos, vNeg, inv2.Mul(x.Inv()), gamma0)

		k1 := idx % Layer1Quads
		slot1 := idx / Layer1Quads
		if p.Fri1Leaves[qi][slot1] != f1Val {
			return fmt.Errorf("FRI layer 0->1 mismatch at query %d", qi)
		}

		y1 := s1.Mul(omegaL1.Pow(uint64(k1)))
		f2Val := fold4(p.Fri1Leaves[qi], y1, omega4, gamma1)

		k2 := k1 % Layer2Quads
		slot2 := k1 / Layer2Quads
		if p.Fri2Leaves[qi][slot2] != f2Val {
			return fmt.Errorf("FRI layer 1->2 mismatch at query %d", qi)
		}

		y2 := s2.Mul(omegaL2.Pow(uint64(k2)))
		f3Val := fold4(p.Fri2Leaves[qi], y2, omega4, gamma2)

		y3 := s3.Mul(omegaL3.Pow(uint64(k2)))
		expected := EvalPolyFp2(p.FinalPoly[:], Fp2FromFp(y3))
		if f3Val != expected {
			return fmt.Errorf("FRI final polynomial mismatch at query %d", qi)
		}
	}

	return nil
}
