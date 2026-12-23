package prover

import "math/bits"

// Goldilocks prime P = 2^64 - 2^32 + 1
const P uint64 = 0xffffffff00000001
const EPSILON uint64 = 0xffffffff // 2^32 - 1 = 2^64 mod P
const GEN uint64 = 7              // multiplicative generator of F_p*

// Fp is an element of the Goldilocks prime field, always canonical in [0, P).
type Fp uint64

func FpFromUint64(x uint64) Fp {
	if x >= P {
		x -= P
	}
	return Fp(x)
}

func (a Fp) Add(b Fp) Fp {
	sum, c := bits.Add64(uint64(a), uint64(b), 0)
	if c != 0 || sum >= P {
		sum -= P
	}
	return Fp(sum)
}

func (a Fp) Sub(b Fp) Fp {
	diff, borrow := bits.Sub64(uint64(a), uint64(b), 0)
	if borrow != 0 {
		diff += P
	}
	return Fp(diff)
}

func (a Fp) Neg() Fp {
	if a == 0 {
		return 0
	}
	return Fp(P - uint64(a))
}

func (a Fp) Mul(b Fp) Fp {
	hi, lo := bits.Mul64(uint64(a), uint64(b))
	return reduce128(hi, lo)
}

func reduce128(hi, lo uint64) Fp {
	hiHi := hi >> 32
	hiLo := hi & 0xffffffff
	// t0 = lo - hiHi (mod P)
	t0, borrow := bits.Sub64(lo, hiHi, 0)
	if borrow != 0 {
		t0 -= EPSILON // t0 += P (mod 2^64) == t0 - EPSILON
	}
	t1 := hiLo * EPSILON
	res, carry := bits.Add64(t0, t1, 0)
	if carry != 0 {
		res += EPSILON
	}
	if res >= P {
		res -= P
	}
	return Fp(res)
}

func (a Fp) Square() Fp {
	return a.Mul(a)
}

func (a Fp) Pow(e uint64) Fp {
	res := Fp(1)
	base := a
	for e > 0 {
		if e&1 == 1 {
			res = res.Mul(base)
		}
		base = base.Square()
		e >>= 1
	}
	return res
}

func (a Fp) Pow7() Fp {
	x2 := a.Square()
	x3 := x2.Mul(a)
	x6 := x3.Square()
	return x6.Mul(a)
}

func (a Fp) Inv() Fp {
	if a == 0 {
		panic("Fp: division by zero")
	}
	return a.Pow(P - 2)
}

// RootOfUnity returns a primitive 2^k-th root of unity in F_p (for 0 <= k <= 32).
func RootOfUnity(k uint) Fp {
	if k > 32 {
		panic("Fp: root order too large")
	}
	// (P - 1) / 2^k
	exp := (P - 1) >> k
	return Fp(GEN).Pow(exp)
}

// Fp2 is an element of F_p[u] / (u^2 - 7).
type Fp2 struct {
	C0, C1 Fp
}

func Fp2FromFp(x Fp) Fp2 { return Fp2{C0: x, C1: 0} }
func Fp2Zero() Fp2       { return Fp2{0, 0} }
func Fp2One() Fp2        { return Fp2{1, 0} }

func (a Fp2) IsZero() bool { return a.C0 == 0 && a.C1 == 0 }

func (a Fp2) Add(b Fp2) Fp2 {
	return Fp2{a.C0.Add(b.C0), a.C1.Add(b.C1)}
}

func (a Fp2) Sub(b Fp2) Fp2 {
	return Fp2{a.C0.Sub(b.C0), a.C1.Sub(b.C1)}
}

func (a Fp2) Neg() Fp2 {
	return Fp2{a.C0.Neg(), a.C1.Neg()}
}

func (a Fp2) Mul(b Fp2) Fp2 {
	a0b0 := a.C0.Mul(b.C0)
	a1b1 := a.C1.Mul(b.C1)
	c0 := a0b0.Add(a1b1.Mul(7))
	c1 := a.C0.Mul(b.C1).Add(a.C1.Mul(b.C0))
	return Fp2{c0, c1}
}

func (a Fp2) MulFp(b Fp) Fp2 {
	return Fp2{a.C0.Mul(b), a.C1.Mul(b)}
}

func (a Fp2) Square() Fp2 {
	return a.Mul(a)
}

func (a Fp2) Pow(e uint64) Fp2 {
	res := Fp2One()
	base := a
	for e > 0 {
		if e&1 == 1 {
			res = res.Mul(base)
		}
		base = base.Square()
		e >>= 1
	}
	return res
}

func (a Fp2) Pow7() Fp2 {
	x2 := a.Square()
	x3 := x2.Mul(a)
	x6 := x3.Square()
	return x6.Mul(a)
}

func (a Fp2) Inv() Fp2 {
	// (c0 + c1*u)^-1 = (c0 - c1*u) / (c0^2 - 7*c1^2)
	norm := a.C0.Square().Sub(a.C1.Square().Mul(7))
	invNorm := norm.Inv()
	return Fp2{a.C0.Mul(invNorm), a.C1.Neg().Mul(invNorm)}
}

// BatchInvFp2 inverts a slice of non-zero Fp2 elements with a single Inv().
func BatchInvFp2(xs []Fp2) []Fp2 {
	n := len(xs)
	if n == 0 {
		return nil
	}
	prefix := make([]Fp2, n)
	prefix[0] = xs[0]
	for i := 1; i < n; i++ {
		prefix[i] = prefix[i-1].Mul(xs[i])
	}
	inv := prefix[n-1].Inv()
	out := make([]Fp2, n)
	for i := n - 1; i > 0; i-- {
		out[i] = inv.Mul(prefix[i-1])
		inv = inv.Mul(xs[i])
	}
	out[0] = inv
	return out
}

// bitReverse permutes a power-of-2 slice in-place.
func bitReverse[T any](a []T) {
	n := len(a)
	for i, j := 1, 0; i < n; i++ {
		bit := n >> 1
		for ; j&bit != 0; bit >>= 1 {
			j ^= bit
		}
		j ^= bit
		if i < j {
			a[i], a[j] = a[j], a[i]
		}
	}
}

// NTTFp performs in-place radix-2 NTT over Fp (len must be power of 2).
func NTTFp(a []Fp, inverse bool) {
	n := len(a)
	if n <= 1 {
		return
	}
	bitReverse(a)
	logN := uint(bits.TrailingZeros(uint(n)))
	for s := uint(1); s <= logN; s++ {
		m := 1 << s
		half := m >> 1
		wStep := RootOfUnity(s)
		if inverse {
			wStep = wStep.Inv()
		}
		for k := 0; k < n; k += m {
			w := Fp(1)
			for j := 0; j < half; j++ {
				u := a[k+j]
				v := a[k+j+half].Mul(w)
				a[k+j] = u.Add(v)
				a[k+j+half] = u.Sub(v)
				w = w.Mul(wStep)
			}
		}
	}
	if inverse {
		invN := Fp(uint64(n)).Inv()
		for i := range a {
			a[i] = a[i].Mul(invN)
		}
	}
}

// NTTFp2 performs in-place radix-2 NTT over Fp2 (len must be power of 2).
func NTTFp2(a []Fp2, inverse bool) {
	n := len(a)
	if n <= 1 {
		return
	}
	bitReverse(a)
	logN := uint(bits.TrailingZeros(uint(n)))
	for s := uint(1); s <= logN; s++ {
		m := 1 << s
		half := m >> 1
		wStep := RootOfUnity(s)
		if inverse {
			wStep = wStep.Inv()
		}
		for k := 0; k < n; k += m {
			w := Fp(1)
			for j := 0; j < half; j++ {
				u := a[k+j]
				v := a[k+j+half].MulFp(w)
				a[k+j] = u.Add(v)
				a[k+j+half] = u.Sub(v)
				w = w.Mul(wStep)
			}
		}
	}
	if inverse {
		invN := Fp(uint64(n)).Inv()
		for i := range a {
			a[i] = a[i].MulFp(invN)
		}
	}
}

// CosetEvalFp evaluates a polynomial (given by coeffs) on shift * <omega_L>.
func CosetEvalFp(coeffs []Fp, L int, shift Fp) []Fp {
	buf := make([]Fp, L)
	sPow := Fp(1)
	for i := 0; i < len(coeffs) && i < L; i++ {
		buf[i] = coeffs[i].Mul(sPow)
		sPow = sPow.Mul(shift)
	}
	NTTFp(buf, false)
	return buf
}

// CosetEvalFp2 evaluates a polynomial over Fp2 on shift * <omega_L>.
func CosetEvalFp2(coeffs []Fp2, L int, shift Fp) []Fp2 {
	buf := make([]Fp2, L)
	sPow := Fp(1)
	for i := 0; i < len(coeffs) && i < L; i++ {
		buf[i] = coeffs[i].MulFp(sPow)
		sPow = sPow.Mul(shift)
	}
	NTTFp2(buf, false)
	return buf
}

// CosetInterpolateFp2 interpolates evals on shift * <omega_L> to coefficients.
func CosetInterpolateFp2(evals []Fp2, shift Fp) []Fp2 {
	L := len(evals)
	coeffs := make([]Fp2, L)
	copy(coeffs, evals)
	NTTFp2(coeffs, true)
	invShift := shift.Inv()
	sPow := Fp(1)
	for i := 0; i < L; i++ {
		coeffs[i] = coeffs[i].MulFp(sPow)
		sPow = sPow.Mul(invShift)
	}
	return coeffs
}

// EvalPolyFp evaluates a polynomial with Fp coefficients at z in Fp2.
func EvalPolyFp(coeffs []Fp, z Fp2) Fp2 {
	res := Fp2Zero()
	for i := len(coeffs) - 1; i >= 0; i-- {
		res = res.Mul(z).Add(Fp2FromFp(coeffs[i]))
	}
	return res
}

// EvalPolyFp2 evaluates a polynomial with Fp2 coefficients at z in Fp2.
func EvalPolyFp2(coeffs []Fp2, z Fp2) Fp2 {
	res := Fp2Zero()
	for i := len(coeffs) - 1; i >= 0; i-- {
		res = res.Mul(z).Add(coeffs[i])
	}
	return res
}
