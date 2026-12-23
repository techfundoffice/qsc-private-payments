package prover

import (
	"encoding/binary"
)

// Transcript implements a Keccak256 Fiat-Shamir sponge compatible with Hyperion/QRVM.
type Transcript struct {
	state [32]byte
}

func NewTranscript(domain string) *Transcript {
	return &Transcript{state: Keccak256([]byte(domain))}
}

func (t *Transcript) AbsorbBytes(data []byte) {
	t.state = Keccak256(t.state[:], data)
}

func (t *Transcript) AbsorbBytes32(b [32]byte) {
	t.state = Keccak256(t.state[:], b[:])
}

func (t *Transcript) AbsorbUint64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	t.AbsorbBytes(buf[:])
}

func (t *Transcript) AbsorbFp2(x Fp2) {
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(x.C0))
	binary.BigEndian.PutUint64(buf[8:16], uint64(x.C1))
	t.AbsorbBytes(buf[:])
}

// SqueezeFp squeezes a uniform element of F_p via rejection sampling.
func (t *Transcript) SqueezeFp() Fp {
	for {
		t.state = Keccak256(t.state[:], []byte{0x01})
		for off := 0; off < 32; off += 8 {
			v := binary.BigEndian.Uint64(t.state[off : off+8])
			if v < P {
				return Fp(v)
			}
		}
	}
}

// SqueezeFp2 squeezes a uniform element of F_{p^2}.
func (t *Transcript) SqueezeFp2() Fp2 {
	c0 := t.SqueezeFp()
	c1 := t.SqueezeFp()
	return Fp2{C0: c0, C1: c1}
}

// SqueezeFp2NonBase squeezes an element of F_{p^2}  F_p (i.e. C1 != 0).
func (t *Transcript) SqueezeFp2NonBase() Fp2 {
	for {
		x := t.SqueezeFp2()
		if x.C1 != 0 {
			return x
		}
	}
}

// CheckPoW checks that Keccak256(state || nonce) has at least powBits leading zero bits.
func (t *Transcript) CheckPoW(nonce uint64, powBits uint) bool {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], nonce)
	h := Keccak256(t.state[:], buf[:])
	top := binary.BigEndian.Uint64(h[0:8])
	return (top >> (64 - powBits)) == 0
}

// GrindPoW finds a nonce satisfying CheckPoW and absorbs it into the transcript.
func (t *Transcript) GrindPoW(powBits uint) uint64 {
	for nonce := uint64(0); ; nonce++ {
		if t.CheckPoW(nonce, powBits) {
			t.AbsorbUint64(nonce)
			return nonce
		}
	}
}

// SqueezeQueryIndices squeezes q indices in [0, bound) where bound is a power of 2.
func (t *Transcript) SqueezeQueryIndices(q int, bound int) []int {
	mask := uint64(bound - 1)
	out := make([]int, 0, q)
	for len(out) < q {
		t.state = Keccak256(t.state[:], []byte{0x02})
		for off := 0; off < 32 && len(out) < q; off += 4 {
			v := uint64(binary.BigEndian.Uint32(t.state[off : off+4]))
			out = append(out, int(v&mask))
		}
	}
	return out
}
