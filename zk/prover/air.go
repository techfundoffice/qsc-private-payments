package prover

import (
	"crypto/rand"
	"encoding/binary"
)

const (
	TraceLen   = 1024 // N = 2^10 = 32 blocks x 32 rows
	LogTrace   = 10
	NumCols    = 13   // s[0..7], ns[0..3], dir
	NumQuots   = 4    // 4 chunks of degree < 2*N = 2048 (total degree < 8192)
	QuotDegree = 2048 // 2*N
	BlindDeg   = 80   // > 2*NumQueries + 2 = 74 for perfect zero-knowledge
	DomainSize = 65536 // L = 2^16, blowup = 32 over QuotDegree = 2048
	LogDomain  = 16
	EvalSize   = 8192 // 8*N: exact domain size for computing Q(X) of degree < 8192
	LogEval    = 13
	CosetShift = Fp(7) // generator of F_p*, disjoint from H
	NumQueries = 36    // 36 * 2.5 + 16 = 106 bits proven Johnson bound, 196 bits conjectured
	PoWBits    = 16
	MerkleDepth = 20
	NumConstraints = 57
)

// PublicInputs are the public values bound to a withdrawal proof.
type PublicInputs struct {
	ChainID       uint64
	PoolAddress   [64]byte // QRVM 64-byte address
	Pool          uint64   // denomination index 0..3
	Root          [4]Fp
	NullifierHash [4]Fp
	Recipient     [64]byte // QRVM 64-byte address
	Fee           uint64   // 0
}

// Witness holds the private note secrets and Merkle path.
type Witness struct {
	NullifierSecret [4]Fp
	Secret          [4]Fp
	Siblings        [MerkleDepth][4]Fp
	PathBits        [MerkleDepth]uint8 // 0 = leaf is left, 1 = leaf is right
}

// Precomputed AIR constants: periodic RC polynomials and subgroup generators.
var (
	TraceGen  Fp       // g = omega_1024
	Omega32   Fp       // g^32 = omega_32
	RCExtPoly [8][8]Fp // 8 degree-7 polynomials in Y = X^32
	RCIntPoly [22]Fp   // 1 degree-21 polynomial in Y = X^32
	ExtRounds = [8]int{1, 2, 3, 4, 27, 28, 29, 30}
)

func init() {
	ensureP2Init()
	TraceGen = RootOfUnity(LogTrace)
	Omega32 = RootOfUnity(5) // 2^5 = 32
	// Verify TraceGen^32 == Omega32
	if TraceGen.Pow(32) != Omega32 {
		panic("TraceGen^32 != Omega32")
	}

	// Interpolate RCExtPoly[col](Y) through (Omega32^r, P2RC[r-1][col]) for r in ExtRounds
	xsExt := make([]Fp, 8)
	for i, r := range ExtRounds {
		xsExt[i] = Omega32.Pow(uint64(r))
	}
	for col := 0; col < 8; col++ {
		ys := make([]Fp, 8)
		for i, r := range ExtRounds {
			ys[i] = P2RC[r-1][col]
		}
		coeffs := lagrangeInterpolateFp(xsExt, ys)
		copy(RCExtPoly[col][:], coeffs)
	}

	// Interpolate RCIntPoly(Y) through (Omega32^r, P2RC[r-1][0]) for r = 5..26
	xsInt := make([]Fp, 22)
	ysInt := make([]Fp, 22)
	for i := 0; i < 22; i++ {
		r := 5 + i
		xsInt[i] = Omega32.Pow(uint64(r))
		ysInt[i] = P2RC[r-1][0]
	}
	coeffsInt := lagrangeInterpolateFp(xsInt, ysInt)
	copy(RCIntPoly[:], coeffsInt)
}

func lagrangeInterpolateFp(xs, ys []Fp) []Fp {
	n := len(xs)
	res := make([]Fp, n)
	for i := 0; i < n; i++ {
		// basis polynomial prod_{j != i} (X - xs[j]) / (xs[i] - xs[j])
		poly := []Fp{1}
		denom := Fp(1)
		for j := 0; j < n; j++ {
			if i == j {
				continue
			}
			denom = denom.Mul(xs[i].Sub(xs[j]))
			next := make([]Fp, len(poly)+1)
			negXj := xs[j].Neg()
			for k, c := range poly {
				next[k] = next[k].Add(c.Mul(negXj))
				next[k+1] = next[k+1].Add(c)
			}
			poly = next
		}
		scale := ys[i].Mul(denom.Inv())
		for k, c := range poly {
			res[k] = res[k].Add(c.Mul(scale))
		}
	}
	return res
}

func randFp() Fp {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		v := binary.BigEndian.Uint64(b[:])
		if v < P {
			return Fp(v)
		}
	}
}

// BuildTrace builds the 1024 x 13 execution trace for the withdrawal witness.
func BuildTrace(w *Witness) [NumCols][TraceLen]Fp {
	var tr [NumCols][TraceLen]Fp

	fillPoseidonBlock := func(blockIdx int, inLeft, inRight [4]Fp) [4]Fp {
		base := blockIdx * 32
		var s [8]Fp
		copy(s[0:4], inLeft[:])
		copy(s[4:8], inRight[:])
		for c := 0; c < 8; c++ {
			tr[c][base] = s[c]
		}
		// r = 0 -> 1: initial M_E
		s = ApplyMEFp(s)
		for c := 0; c < 8; c++ {
			tr[c][base+1] = s[c]
		}
		// r = 1..4: 4 initial external rounds
		for r := 1; r <= 4; r++ {
			for c := 0; c < 8; c++ {
				s[c] = s[c].Add(P2RC[r-1][c]).Pow7()
			}
			s = ApplyMEFp(s)
			for c := 0; c < 8; c++ {
				tr[c][base+r+1] = s[c]
			}
		}
		// r = 5..26: 22 internal rounds
		for r := 5; r <= 26; r++ {
			s[0] = s[0].Add(P2RC[r-1][0]).Pow7()
			s = ApplyMIFp(s)
			for c := 0; c < 8; c++ {
				tr[c][base+r+1] = s[c]
			}
		}
		// r = 27..30: 4 final external rounds
		for r := 27; r <= 30; r++ {
			for c := 0; c < 8; c++ {
				s[c] = s[c].Add(P2RC[r-1][c]).Pow7()
			}
			s = ApplyMEFp(s)
			for c := 0; c < 8; c++ {
				tr[c][base+r+1] = s[c]
			}
		}
		return [4]Fp{s[0], s[1], s[2], s[3]}
	}

	// Block 0: nullifierHash = Poseidon2(DomainNullifier, nullifierSecret)
	fillPoseidonBlock(0, DomainNullifier, w.NullifierSecret)
	// Carry nullifierSecret in ns[0..3] (cols 8..11) for rows 0..31
	for row := 0; row <= 31; row++ {
		for j := 0; j < 4; j++ {
			tr[8+j][row] = w.NullifierSecret[j]
		}
	}

	// Block 1: commitment = Poseidon2(nullifierSecret, secret)
	curHash := fillPoseidonBlock(1, w.NullifierSecret, w.Secret)

	// Blocks 2..21: 20 Merkle levels
	for lvl := 0; lvl < MerkleDepth; lvl++ {
		prevEndRow := (lvl+1)*32 + 31 // end of block (lvl+1)
		sib := w.Siblings[lvl]
		dir := Fp(w.PathBits[lvl])
		for j := 0; j < 4; j++ {
			tr[8+j][prevEndRow] = sib[j]
		}
		tr[12][prevEndRow] = dir

		var left, right [4]Fp
		if w.PathBits[lvl] == 0 {
			left = curHash
			right = sib
		} else {
			left = sib
			right = curHash
		}
		curHash = fillPoseidonBlock(lvl+2, left, right)
	}

	// Blocks 22..31: padding blocks (valid Poseidon2 runs on zeros)
	var zero4 [4]Fp
	for b := 22; b < 32; b++ {
		fillPoseidonBlock(b, zero4, zero4)
	}

	return tr
}

// BlindTracePoly interpolates a trace column on H and adds r(X)*(X^N - 1) with deg(r) < BlindDeg.
func BlindTracePoly(col []Fp) []Fp {
	// Interpolate on H of size N = 1024
	coeffs := make([]Fp, TraceLen)
	copy(coeffs, col)
	NTTFp(coeffs, true)

	// Add random blinding polynomial r(X) * (X^N - 1), deg(r) < BlindDeg
	out := make([]Fp, TraceLen+BlindDeg)
	copy(out, coeffs)
	for i := 0; i < BlindDeg; i++ {
		r := randFp()
		out[i] = out[i].Sub(r)
		out[TraceLen+i] = out[TraceLen+i].Add(r)
	}
	return out
}

// EvalCombinedConstraintAt evaluates sum_{m=0}^{56} alpha^m * C_m(cur, nxt, x) / Z_m(x) at x in Fp2.
// Used both by the verifier at the DEEP point z and (via Fp2 wrapper) by the prover on the eval domain.
func EvalCombinedConstraintAt(cur, nxt [NumCols]Fp2, x Fp2, alpha Fp2, pub *PublicInputs) Fp2 {
	// Compute Y = x^32 (5 squarings)
	y := x.Square().Square().Square().Square().Square()

	// Denominators:
	// 0: Z_0 = Y - 1
	z0 := y.Sub(Fp2One())
	// 1: Z_ext = prod_{r in ExtRounds} (Y - Omega32^r)
	zExt := Fp2One()
	for _, r := range ExtRounds {
		zExt = zExt.Mul(y.Sub(Fp2FromFp(Omega32.Pow(uint64(r)))))
	}
	// 2: Z_int = prod_{r=5..26} (Y - Omega32^r)
	zInt := Fp2One()
	wPow := Omega32.Pow(5)
	for i := 0; i < 22; i++ {
		zInt = zInt.Mul(y.Sub(Fp2FromFp(wPow)))
		wPow = wPow.Mul(Omega32)
	}
	// 3: Z_row0 = x - 1
	zRow0 := x.Sub(Fp2One())
	// 4: Z_carry = prod_{k=0..30} (x - g^k)
	zCarry := Fp2One()
	gPow := Fp(1)
	for k := 0; k <= 30; k++ {
		zCarry = zCarry.Mul(x.Sub(Fp2FromFp(gPow)))
		gPow = gPow.Mul(TraceGen)
	}
	// 5: Z_row31 = x - g^31
	zRow31 := x.Sub(Fp2FromFp(TraceGen.Pow(31)))
	// 6: Z_merkle = prod_{b=1..20} (x - g^(32*b + 31))
	zMerkle := Fp2One()
	gStep := TraceGen.Pow(32)
	gCur := TraceGen.Pow(63) // 32*1 + 31
	for b := 1; b <= 20; b++ {
		zMerkle = zMerkle.Mul(x.Sub(Fp2FromFp(gCur)))
		gCur = gCur.Mul(gStep)
	}
	// 7: Z_row703 = x - g^703
	zRow703 := x.Sub(Fp2FromFp(TraceGen.Pow(703)))

	denoms := []Fp2{z0, zExt, zInt, zRow0, zCarry, zRow31, zMerkle, zRow703}
	invDenoms := BatchInvFp2(denoms)

	var sCur, sNxt [8]Fp2
	for j := 0; j < 8; j++ {
		sCur[j] = cur[j]
		sNxt[j] = nxt[j]
	}

	acc := Fp2Zero()
	aPow := Fp2One()
	addGroup := func(vals []Fp2, invZ Fp2) {
		groupSum := Fp2Zero()
		for _, v := range vals {
			groupSum = groupSum.Add(aPow.Mul(v))
			aPow = aPow.Mul(alpha)
		}
		acc = acc.Add(groupSum.Mul(invZ))
	}

	// Group A (8): Initial M_E at r = 0
	me0 := ApplyMEFp2(sCur)
	var grpA [8]Fp2
	for j := 0; j < 8; j++ {
		grpA[j] = sNxt[j].Sub(me0[j])
	}
	addGroup(grpA[:], invDenoms[0])

	// Group B (8): External rounds at r in ExtRounds
	var extIn [8]Fp2
	for j := 0; j < 8; j++ {
		rc := EvalPolyFp(RCExtPoly[j][:], y)
		extIn[j] = sCur[j].Add(rc).Pow7()
	}
	meExt := ApplyMEFp2(extIn)
	var grpB [8]Fp2
	for j := 0; j < 8; j++ {
		grpB[j] = sNxt[j].Sub(meExt[j])
	}
	addGroup(grpB[:], invDenoms[1])

	// Group C (8): Internal rounds at r = 5..26
	rcInt := EvalPolyFp(RCIntPoly[:], y)
	var intIn [8]Fp2
	intIn[0] = sCur[0].Add(rcInt).Pow7()
	for j := 1; j < 8; j++ {
		intIn[j] = sCur[j]
	}
	miInt := ApplyMIFp2(intIn)
	var grpC [8]Fp2
	for j := 0; j < 8; j++ {
		grpC[j] = sNxt[j].Sub(miInt[j])
	}
	addGroup(grpC[:], invDenoms[2])

	// Group D (8): Boundary at row 0
	var grpD [8]Fp2
	for j := 0; j < 4; j++ {
		grpD[j] = cur[j].Sub(Fp2FromFp(DomainNullifier[j]))
		grpD[4+j] = cur[8+j].Sub(cur[4+j])
	}
	addGroup(grpD[:], invDenoms[3])

	// Group E (4): Carry ns[0..3] on rows 0..30
	var grpE [4]Fp2
	for j := 0; j < 4; j++ {
		grpE[j] = nxt[8+j].Sub(cur[8+j])
	}
	addGroup(grpE[:], invDenoms[4])

	// Group F (8): Boundary at row 31
	var grpF [8]Fp2
	for j := 0; j < 4; j++ {
		grpF[j] = cur[j].Sub(Fp2FromFp(pub.NullifierHash[j]))
		grpF[4+j] = nxt[j].Sub(cur[8+j])
	}
	addGroup(grpF[:], invDenoms[5])

	// Group G (9): Merkle routing at rows 32*b + 31 for b = 1..20
	dir := cur[12]
	var grpG [9]Fp2
	grpG[0] = dir.Mul(Fp2One().Sub(dir))
	for j := 0; j < 4; j++ {
		diff := cur[8+j].Sub(cur[j])
		leftExpected := cur[j].Add(dir.Mul(diff))
		rightExpected := cur[8+j].Sub(dir.Mul(diff))
		grpG[1+j] = nxt[j].Sub(leftExpected)
		grpG[5+j] = nxt[4+j].Sub(rightExpected)
	}
	addGroup(grpG[:], invDenoms[6])

	// Group H (4): Boundary at row 703
	var grpH [4]Fp2
	for j := 0; j < 4; j++ {
		grpH[j] = cur[j].Sub(Fp2FromFp(pub.Root[j]))
	}
	addGroup(grpH[:], invDenoms[7])

	return acc
}
