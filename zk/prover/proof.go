package prover

import (
	"encoding/binary"
	"errors"
)

const ProofFixedHeaderLen = 128 + (2*NumCols+NumQuots+FinalPolyDeg)*16 + 8 +
	NumQueries*(2*NumCols*8+2*NumQuots*16+4*16+4*16) + 8

// MarshalBinary encodes the proof into the exact wire format expected by QSCNotePoolV2.
func (p *Proof) MarshalBinary() []byte {
	totalHashes := len(p.TraceProof) + len(p.QuotProof) + len(p.Fri1Proof) + len(p.Fri2Proof)
	buf := make([]byte, ProofFixedHeaderLen+totalHashes*32)
	off := 0

	put32 := func(b [32]byte) { copy(buf[off:off+32], b[:]); off += 32 }
	putU64 := func(v uint64) { binary.BigEndian.PutUint64(buf[off:off+8], v); off += 8 }
	putFp2 := func(x Fp2) { putU64(uint64(x.C0)); putU64(uint64(x.C1)) }

	put32(p.TraceRoot)
	put32(p.QuotientRoot)
	put32(p.FriRoot1)
	put32(p.FriRoot2)

	for i := 0; i < NumCols; i++ {
		putFp2(p.DeepTraceZ[i])
	}
	for i := 0; i < NumCols; i++ {
		putFp2(p.DeepTraceGZ[i])
	}
	for i := 0; i < NumQuots; i++ {
		putFp2(p.DeepQuotZ[i])
	}
	for i := 0; i < FinalPolyDeg; i++ {
		putFp2(p.FinalPoly[i])
	}
	putU64(p.PoWNonce)

	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 2*NumCols; j++ {
			putU64(uint64(p.TraceLeaves[qi][j]))
		}
	}
	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 2*NumQuots; j++ {
			putFp2(p.QuotLeaves[qi][j])
		}
	}
	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 4; j++ {
			putFp2(p.Fri1Leaves[qi][j])
		}
	}
	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 4; j++ {
			putFp2(p.Fri2Leaves[qi][j])
		}
	}

	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(p.TraceProof)))
	binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(len(p.QuotProof)))
	binary.BigEndian.PutUint16(buf[off+4:off+6], uint16(len(p.Fri1Proof)))
	binary.BigEndian.PutUint16(buf[off+6:off+8], uint16(len(p.Fri2Proof)))
	off += 8

	for _, h := range p.TraceProof {
		put32(h)
	}
	for _, h := range p.QuotProof {
		put32(h)
	}
	for _, h := range p.Fri1Proof {
		put32(h)
	}
	for _, h := range p.Fri2Proof {
		put32(h)
	}
	return buf
}

// UnmarshalProof decodes and strictly validates canonical field elements and exact length.
func UnmarshalProof(data []byte) (*Proof, error) {
	if len(data) < ProofFixedHeaderLen {
		return nil, errors.New("proof too short")
	}
	p := &Proof{}
	off := 0
	var bad bool

	get32 := func() [32]byte {
		var b [32]byte
		copy(b[:], data[off:off+32])
		off += 32
		return b
	}
	getU64 := func() uint64 {
		v := binary.BigEndian.Uint64(data[off : off+8])
		off += 8
		return v
	}
	getFp := func() Fp {
		v := getU64()
		if v >= P {
			bad = true
		}
		return Fp(v)
	}
	getFp2 := func() Fp2 {
		return Fp2{C0: getFp(), C1: getFp()}
	}

	p.TraceRoot = get32()
	p.QuotientRoot = get32()
	p.FriRoot1 = get32()
	p.FriRoot2 = get32()

	for i := 0; i < NumCols; i++ {
		p.DeepTraceZ[i] = getFp2()
	}
	for i := 0; i < NumCols; i++ {
		p.DeepTraceGZ[i] = getFp2()
	}
	for i := 0; i < NumQuots; i++ {
		p.DeepQuotZ[i] = getFp2()
	}
	for i := 0; i < FinalPolyDeg; i++ {
		p.FinalPoly[i] = getFp2()
	}
	p.PoWNonce = getU64()

	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 2*NumCols; j++ {
			p.TraceLeaves[qi][j] = getFp()
		}
	}
	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 2*NumQuots; j++ {
			p.QuotLeaves[qi][j] = getFp2()
		}
	}
	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 4; j++ {
			p.Fri1Leaves[qi][j] = getFp2()
		}
	}
	for qi := 0; qi < NumQueries; qi++ {
		for j := 0; j < 4; j++ {
			p.Fri2Leaves[qi][j] = getFp2()
		}
	}
	if bad {
		return nil, errors.New("non-canonical Goldilocks element in proof")
	}

	nT := int(binary.BigEndian.Uint16(data[off : off+2]))
	nQ := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	nF1 := int(binary.BigEndian.Uint16(data[off+4 : off+6]))
	nF2 := int(binary.BigEndian.Uint16(data[off+6 : off+8]))
	off += 8

	expectedLen := ProofFixedHeaderLen + 32*(nT+nQ+nF1+nF2)
	if len(data) != expectedLen {
		return nil, errors.New("proof length mismatch")
	}

	p.TraceProof = make([][32]byte, nT)
	for i := 0; i < nT; i++ {
		p.TraceProof[i] = get32()
	}
	p.QuotProof = make([][32]byte, nQ)
	for i := 0; i < nQ; i++ {
		p.QuotProof[i] = get32()
	}
	p.Fri1Proof = make([][32]byte, nF1)
	for i := 0; i < nF1; i++ {
		p.Fri1Proof[i] = get32()
	}
	p.Fri2Proof = make([][32]byte, nF2)
	for i := 0; i < nF2; i++ {
		p.Fri2Proof[i] = get32()
	}
	return p, nil
}
