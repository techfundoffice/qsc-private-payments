package prover

import (
	"encoding/binary"
	"golang.org/x/crypto/sha3"
)

// Poseidon2 over Goldilocks: t = 8, d = 7, R_F = 8 (4+4), R_P = 22 (total 30 rounds).
// Follows Grassi, Khovratovich, Schofnegger (ePrint 2023/323).
const (
	P2Width   = 8
	P2FullR   = 8  // 4 initial + 4 final
	P2PartR   = 22 // internal rounds
	P2TotalR  = 30 // total rounds
)

// Internal diagonal vector mu for M_I = diag(mu) + J (all-1s matrix).
// Distinct small integers [1, 2, 3, 4, 5, 6, 7, 8]:
// det(M_I) != 0 and no non-trivial invariant subspaces over Goldilocks.
var P2InternalDiag = [P2Width]Fp{1, 2, 3, 4, 5, 6, 7, 8}

// Round constants: 30 rounds x 8 elements (for internal rounds only [0] is used).
// Deterministically derived from Keccak256("QSC-Poseidon2-GL-t8-RC-v1" || round || col).
var P2RC [P2TotalR][P2Width]Fp
func init() { ensureP2Init() }

// Domain separator for nullifierHash = Poseidon2(DomainNullifier, nullifierSecret).
var DomainNullifier = [4]Fp{0x5153435f4e554c4c, 1, 0, 0} // "QSC_NULL", 1, 0, 0

// Empty leaf constant for Merkle tree.
var EmptyLeaf = [4]Fp{0x5153435f454d5054, 0, 0, 0} // "QSC_EMPT", 0, 0, 0

var p2Inited bool
func ensureP2Init() {
	if p2Inited {
		return
	}
	p2Inited = true
	for r := 0; r < P2TotalR; r++ {
		for c := 0; c < P2Width; c++ {
			P2RC[r][c] = deriveRC(uint32(r), uint32(c))
		}
	}
}

func deriveRC(r, c uint32) Fp {
	for ctr := uint32(0); ; ctr++ {
		h := sha3.NewLegacyKeccak256()
		h.Write([]byte("QSC-Poseidon2-GL-t8-RC-v1"))
		var buf [12]byte
		binary.BigEndian.PutUint32(buf[0:4], r)
		binary.BigEndian.PutUint32(buf[4:8], c)
		binary.BigEndian.PutUint32(buf[8:12], ctr)
		h.Write(buf[:])
		var out [32]byte
		h.Sum(out[:0])
		v := binary.BigEndian.Uint64(out[0:8])
		if v < P {
			return Fp(v)
		}
	}
}

// applyM4 applies the Poseidon2 4x4 MDS matrix M4 (ePrint 2023/323 eq. 2):
// [[5, 7, 1, 3], [4, 6, 1, 1], [1, 3, 5, 7], [1, 1, 4, 6]]
func applyM4Fp(x [4]Fp) [4]Fp {
	t0 := x[0].Add(x[1])
	t1 := x[2].Add(x[3])
	t2 := x[1].Add(x[1]).Add(t1)       // 2*x1 + x2 + x3
	t3 := x[3].Add(x[3]).Add(t0)       // x0 + x1 + 2*x3
	t4 := t1.Add(t1).Add(t1).Add(t1).Add(t3) // 4*t1 + t3
	t5 := t0.Add(t0).Add(t0).Add(t0).Add(t2) // 4*t0 + t2
	t6 := t3.Add(t5)
	t7 := t2.Add(t4)
	return [4]Fp{t6, t5, t7, t4}
}

// ApplyMEFp applies the external linear layer M_E = [[2*M4, M4], [M4, 2*M4]].
func ApplyMEFp(s [P2Width]Fp) [P2Width]Fp {
	a := applyM4Fp([4]Fp{s[0], s[1], s[2], s[3]})
	b := applyM4Fp([4]Fp{s[4], s[5], s[6], s[7]})
	var out [P2Width]Fp
	for j := 0; j < 4; j++ {
		sum := a[j].Add(b[j])
		out[j] = a[j].Add(sum)
		out[4+j] = b[j].Add(sum)
	}
	return out
}

// ApplyMIFp applies the internal linear layer M_I = diag(mu) + J.
func ApplyMIFp(s [P2Width]Fp) [P2Width]Fp {
	sum := Fp(0)
	for j := 0; j < P2Width; j++ {
		sum = sum.Add(s[j])
	}
	var out [P2Width]Fp
	for j := 0; j < P2Width; j++ {
		out[j] = s[j].Mul(P2InternalDiag[j]).Add(sum)
	}
	return out
}

// Fp2 versions for DEEP constraint evaluation at z in Fp2.
func applyM4Fp2(x [4]Fp2) [4]Fp2 {
	t0 := x[0].Add(x[1])
	t1 := x[2].Add(x[3])
	t2 := x[1].Add(x[1]).Add(t1)
	t3 := x[3].Add(x[3]).Add(t0)
	t4 := t1.Add(t1).Add(t1).Add(t1).Add(t3)
	t5 := t0.Add(t0).Add(t0).Add(t0).Add(t2)
	t6 := t3.Add(t5)
	t7 := t2.Add(t4)
	return [4]Fp2{t6, t5, t7, t4}
}

func ApplyMEFp2(s [P2Width]Fp2) [P2Width]Fp2 {
	a := applyM4Fp2([4]Fp2{s[0], s[1], s[2], s[3]})
	b := applyM4Fp2([4]Fp2{s[4], s[5], s[6], s[7]})
	var out [P2Width]Fp2
	for j := 0; j < 4; j++ {
		sum := a[j].Add(b[j])
		out[j] = a[j].Add(sum)
		out[4+j] = b[j].Add(sum)
	}
	return out
}

func ApplyMIFp2(s [P2Width]Fp2) [P2Width]Fp2 {
	sum := Fp2Zero()
	for j := 0; j < P2Width; j++ {
		sum = sum.Add(s[j])
	}
	var out [P2Width]Fp2
	for j := 0; j < P2Width; j++ {
		out[j] = s[j].MulFp(P2InternalDiag[j]).Add(sum)
	}
	return out
}

// Poseidon2Permute runs the full 30-round Poseidon2 permutation.
func Poseidon2Permute(state [P2Width]Fp) [P2Width]Fp {
	s := ApplyMEFp(state)
	// 4 initial external rounds
	for r := 0; r < 4; r++ {
		for j := 0; j < P2Width; j++ {
			s[j] = s[j].Add(P2RC[r][j]).Pow7()
		}
		s = ApplyMEFp(s)
	}
	// 22 internal rounds
	for r := 4; r < 4+P2PartR; r++ {
		s[0] = s[0].Add(P2RC[r][0]).Pow7()
		s = ApplyMIFp(s)
	}
	// 4 final external rounds
	for r := 4 + P2PartR; r < P2TotalR; r++ {
		for j := 0; j < P2Width; j++ {
			s[j] = s[j].Add(P2RC[r][j]).Pow7()
		}
		s = ApplyMEFp(s)
	}
	return s
}

// Poseidon2Hash2 hashes two 4-element digests into one 4-element digest.
func Poseidon2Hash2(left, right [4]Fp) [4]Fp {
	var state [P2Width]Fp
	copy(state[0:4], left[:])
	copy(state[4:8], right[:])
	out := Poseidon2Permute(state)
	return [4]Fp{out[0], out[1], out[2], out[3]}
}

// DigestToBytes32 packs 4 Goldilocks elements big-endian into 32 bytes.
func DigestToBytes32(d [4]Fp) [32]byte {
	var b [32]byte
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint64(b[i*8:(i+1)*8], uint64(d[i]))
	}
	return b
}

// Bytes32ToDigest unpacks 32 bytes big-endian into 4 Goldilocks elements.
func Bytes32ToDigest(b [32]byte) ([4]Fp, bool) {
	var d [4]Fp
	for i := 0; i < 4; i++ {
		v := binary.BigEndian.Uint64(b[i*8 : (i+1)*8])
		if v >= P {
			return d, false
		}
		d[i] = Fp(v)
	}
	return d, true
}

func ComputeCommitment(nullifierSecret, secret [4]Fp) [4]Fp {
	return Poseidon2Hash2(nullifierSecret, secret)
}

func ComputeNullifierHash(nullifierSecret [4]Fp) [4]Fp {
	return Poseidon2Hash2(DomainNullifier, nullifierSecret)
}
