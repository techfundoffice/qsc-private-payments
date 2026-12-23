package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"strings"
	"testing"

	qrl "github.com/theQRL/go-qrl"
	"github.com/theQRL/go-qrl/accounts/abi"
	"github.com/theQRL/go-qrl/accounts/abi/bind/backends"
	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/core"
	"github.com/theQRL/go-qrl/core/types"
	"github.com/theQRL/go-qrl/crypto"
	pqwallet "github.com/theQRL/go-qrl/crypto/pqcrypto/wallet"
)

const levels = 20

// QRVM topics are 64-byte words. Hyperion stores ABI bytes32 values (event
// signature hashes, indexed bytes32) left-aligned (value || zero padding) and
// integers right-aligned.
func topicIs(tp common.LogTopic, id common.Hash) bool {
	return bytes.Equal(tp[:32], id[:]) && bytes.Equal(tp[32:], make([]byte, 32))
}

func topicHash(tp common.LogTopic) b32 {
	var o b32
	copy(o[:], tp[:32])
	return o
}

func topicUint(tp common.LogTopic) *big.Int { return new(big.Int).SetBytes(tp[:]) }

type env struct {
	t     testing.TB
	sim   *backends.SimulatedBackend
	abi   abi.ABI
	aabi  abi.ABI
	pool  common.Address
	users []pqwallet.Wallet
	model *model
}

func key(t testing.TB) pqwallet.Wallet {
	w, err := pqwallet.Generate(pqwallet.ML_DSA_87)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func qsc(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }

func denom(p int) *big.Int { return qsc([]int64{1, 10, 100, 1000}[p]) }

func loadABI(t testing.TB, file, name string) (abi.ABI, []byte) {
	b, err := os.ReadFile("../contracts/build.json")
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Contracts map[string]map[string]struct {
			ABI  json.RawMessage `json:"abi"`
			QRVM struct {
				Bytecode struct{ Object string } `json:"bytecode"`
			} `json:"qrvm"`
		} `json:"contracts"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	art := out.Contracts[file][name]
	a, err := abi.JSON(strings.NewReader(string(art.ABI)))
	if err != nil {
		t.Fatal(err)
	}
	return a, common.FromHex(art.QRVM.Bytecode.Object)
}

func setupF(t testing.TB) *env { return setupTB(t) }

func setup(t *testing.T) *env { return setupTB(t) }

func setupTB(t testing.TB) *env {
	pabi, code := loadABI(t, "QSCNotePool.hyp", "QSCNotePool")
	aabi, _ := loadABI(t, "PoolAttackers.hyp", "ReenterOnPay")
	alloc := core.GenesisAlloc{}
	var users []pqwallet.Wallet
	for i := 0; i < 6; i++ {
		u := key(t)
		users = append(users, u)
		alloc[u.GetAddress()] = core.GenesisAccount{Balance: new(big.Int).Mul(big.NewInt(1_000_000), big.NewInt(1e18))}
	}
	sim := backends.NewSimulatedBackend(alloc, 20_000_000)
	t.Cleanup(func() { _ = sim.Close() })
	e := &env{t: t, sim: sim, abi: pabi, aabi: aabi, users: users}
	r := e.send(users[0], nil, big.NewInt(0), code, true)
	e.pool = r.ContractAddress
	e.model = newModel(e)
	return e
}

func (e *env) send(w pqwallet.Wallet, to *common.Address, value *big.Int, data []byte, ok bool) *types.Receipt {
	e.t.Helper()
	ctx := context.Background()
	nonce, _ := e.sim.PendingNonceAt(ctx, w.GetAddress())
	head, _ := e.sim.HeaderByNumber(ctx, nil)
	tip := big.NewInt(1_000_000_000)
	feeCap := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
	tx, err := types.SignNewTx(w, types.NewZondSigner(big.NewInt(1337)), &types.DynamicFeeTx{
		ChainID: big.NewInt(1337), Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: 8_000_000, To: to, Value: value, Data: data})
	if err != nil {
		e.t.Fatalf("sign: %v", err)
	}
	if err := e.sim.SendTransaction(ctx, tx); err != nil {
		if !ok {
			return &types.Receipt{Status: 0}
		}
		e.t.Fatalf("send: %v", err)
	}
	e.sim.Commit()
	r, err := e.sim.TransactionReceipt(ctx, tx.Hash())
	if err != nil {
		e.t.Fatalf("receipt: %v", err)
	}
	if ok && r.Status != 1 {
		e.t.Fatalf("expected success, reverted: %s", e.revertReason(w, to, value, data))
	}
	if !ok && r.Status != 0 {
		e.t.Fatalf("expected revert, succeeded")
	}
	return r
}

func (e *env) revertReason(w pqwallet.Wallet, to *common.Address, value *big.Int, data []byte) string {
	_, err := e.sim.CallContract(context.Background(), qrl.CallMsg{From: w.GetAddress(), To: to, Value: value, Data: data, Gas: 8_000_000}, nil)
	if err == nil {
		return "(call did not revert)"
	}
	return err.Error()
}

func (e *env) pack(m string, args ...any) []byte {
	d, err := e.abi.Pack(m, args...)
	if err != nil {
		e.t.Fatalf("pack %s: %v", m, err)
	}
	return d
}

func (e *env) call(m string, args ...any) []any {
	e.t.Helper()
	res, err := e.sim.CallContract(context.Background(), qrl.CallMsg{To: &e.pool, Data: e.pack(m, args...)}, nil)
	if err != nil {
		e.t.Fatalf("call %s: %v", m, err)
	}
	v, err := e.abi.Unpack(m, res)
	if err != nil {
		e.t.Fatalf("unpack %s: %v", m, err)
	}
	return v
}

func (e *env) bal(a common.Address) *big.Int {
	b, _ := e.sim.BalanceAt(context.Background(), a, nil)
	return b
}

// ---------- off-chain note / tree helpers (mirror of the contract) ----------

type b32 = [32]byte

func keccak(parts ...[]byte) b32 {
	var o b32
	copy(o[:], crypto.Keccak256(parts...))
	return o
}

func addrBytes(a common.Address) []byte { return a[:] }

func commitment(ns, s b32, r common.Address) b32 { return keccak(ns[:], s[:], addrBytes(r)) }
func nullifier(ns b32) b32                       { return keccak([]byte("nullifier"), ns[:]) }

func rnd() b32 {
	var b b32
	crand.Read(b[:])
	return b
}

type note struct {
	pool      int
	ns, s     b32
	recipient common.Address
	index     uint32
	withdrawn bool
}

type tree struct {
	leaves []b32
	zeros  [levels]b32
}

func newTree() *tree {
	t := &tree{}
	z := keccak([]byte("QSCNotePool empty leaf"))
	for i := 0; i < levels; i++ {
		t.zeros[i] = z
		z = keccak(z[:], z[:])
	}
	return t
}

func (t *tree) rootAndPath(idx int) (b32, [levels]b32) {
	layer := append([]b32{}, t.leaves...)
	var path [levels]b32
	cur := idx
	for l := 0; l < levels; l++ {
		sib := cur ^ 1
		if sib < len(layer) {
			path[l] = layer[sib]
		} else {
			path[l] = t.zeros[l]
		}
		var next []b32
		for i := 0; i < len(layer); i += 2 {
			r := t.zeros[l]
			if i+1 < len(layer) {
				r = layer[i+1]
			}
			next = append(next, keccak(layer[i][:], r[:]))
		}
		if len(next) == 0 {
			next = []b32{keccak(t.zeros[l][:], t.zeros[l][:])}
		}
		layer = next
		cur /= 2
	}
	return layer[0], path
}

type model struct {
	e     *env
	trees [4]*tree
	notes []*note
}

func newModel(e *env) *model {
	m := &model{e: e}
	for i := range m.trees {
		m.trees[i] = newTree()
	}
	return m
}

func (e *env) deposit(u pqwallet.Wallet, p int, value *big.Int, c b32, ok bool) *types.Receipt {
	return e.send(u, &e.pool, value, e.pack("deposit", big.NewInt(int64(p)), c), ok)
}

func (m *model) deposit(u pqwallet.Wallet, p int, recipient common.Address) *note {
	n := &note{pool: p, ns: rnd(), s: rnd(), recipient: recipient}
	c := commitment(n.ns, n.s, n.recipient)
	m.e.deposit(u, p, denom(p), c, true)
	n.index = uint32(len(m.trees[p].leaves))
	m.trees[p].leaves = append(m.trees[p].leaves, c)
	m.notes = append(m.notes, n)
	return n
}

func (m *model) withdrawData(n *note, root b32, idx uint32, path [levels]b32, recipient common.Address, ns, s b32, p int) []byte {
	return m.e.pack("withdraw", big.NewInt(int64(p)), root, ns, s, recipient, idx, path)
}

func (m *model) withdraw(u pqwallet.Wallet, n *note, ok bool) *types.Receipt {
	root, path := m.trees[n.pool].rootAndPath(int(n.index))
	r := m.e.send(u, &m.e.pool, big.NewInt(0), m.withdrawData(n, root, n.index, path, n.recipient, n.ns, n.s, n.pool), ok)
	if ok {
		n.withdrawn = true
	}
	return r
}

// checkInvariants compares chain state with the model.
func (m *model) checkInvariants(tag string) {
	e := m.e
	e.t.Helper()
	total := big.NewInt(0)
	for p := 0; p < 4; p++ {
		var dep, wd int64
		for _, n := range m.notes {
			if n.pool == p {
				dep++
				if n.withdrawn {
					wd++
				}
			}
		}
		if got := e.call("nextIndex", big.NewInt(int64(p)))[0].(uint32); got != uint32(dep) {
			e.t.Fatalf("%s: pool %d nextIndex %d != %d", tag, p, got, dep)
		}
		if got := e.call("deposits", big.NewInt(int64(p)))[0].(*big.Int); got.Int64() != dep {
			e.t.Fatalf("%s: pool %d deposits %s != %d", tag, p, got, dep)
		}
		if got := e.call("withdrawals", big.NewInt(int64(p)))[0].(*big.Int); got.Int64() != wd {
			e.t.Fatalf("%s: pool %d withdrawals %s != %d", tag, p, got, wd)
		}
		root, _ := m.trees[p].rootAndPath(0)
		cr := e.call("currentRoot", big.NewInt(int64(p)))[0].(b32)
		if cr != root {
			e.t.Fatalf("%s: pool %d root mismatch", tag, p)
		}
		pb := e.call("poolBalance", big.NewInt(int64(p)))[0].(*big.Int)
		exp := new(big.Int).Mul(big.NewInt(dep-wd), denom(p))
		if pb.Cmp(exp) != 0 {
			e.t.Fatalf("%s: pool %d balance %s != %s", tag, p, pb, exp)
		}
		total.Add(total, exp)
	}
	if cb := e.bal(e.pool); cb.Cmp(total) != 0 {
		e.t.Fatalf("%s: contract balance %s != expected %s", tag, cb, total)
	}
}

// ---------------- tests ----------------

func TestConstructorAndViews(t *testing.T) {
	e := setup(t)
	for p := 0; p < 4; p++ {
		if d := e.call("denomination", big.NewInt(int64(p)))[0].(*big.Int); d.Cmp(denom(p)) != 0 {
			t.Fatalf("denom %d = %s", p, d)
		}
		if n := e.call("nextIndex", big.NewInt(int64(p)))[0].(uint32); n != 0 {
			t.Fatal("nextIndex not 0")
		}
		root, _ := e.model.trees[p].rootAndPath(0)
		if cr := e.call("currentRoot", big.NewInt(int64(p)))[0].(b32); cr != root {
			t.Fatal("empty root mismatch")
		}
		if k := e.call("isKnownRoot", big.NewInt(int64(p)), root)[0].(bool); !k {
			t.Fatal("empty root unknown")
		}
	}
	if _, err := e.sim.CallContract(context.Background(), qrl.CallMsg{To: &e.pool, Data: e.pack("denomination", big.NewInt(4))}, nil); err == nil {
		t.Fatal("denomination(4) should revert")
	}
	for _, c := range []struct {
		n string
		v *big.Int
	}{{"LEVELS", big.NewInt(20)}, {"ROOT_HISTORY", big.NewInt(100)}, {"POOL_COUNT", big.NewInt(4)}} {
		if got := e.call(c.n)[0].(uint32); big.NewInt(int64(got)).Cmp(c.v) != 0 {
			t.Fatalf("%s = %d", c.n, got)
		}
	}
	e.model.checkInvariants("init")
}

func TestHashHelpersMatchGo(t *testing.T) {
	e := setup(t)
	ns, s := rnd(), rnd()
	r := e.users[1].GetAddress()
	if got := e.call("computeCommitment", ns, s, r)[0].(b32); got != commitment(ns, s, r) {
		t.Fatal("commitment mismatch")
	}
	if got := e.call("computeNullifierHash", ns)[0].(b32); got != nullifier(ns) {
		t.Fatal("nullifier mismatch")
	}
	if got := e.call("hashLeftRight", ns, s)[0].(b32); got != keccak(ns[:], s[:]) {
		t.Fatal("hashLeftRight mismatch")
	}
}

func TestDepositAllPoolsAndRejections(t *testing.T) {
	e := setup(t)
	u := e.users[1]
	for p := 0; p < 4; p++ {
		e.model.deposit(u, p, e.users[2].GetAddress())
	}
	e.model.checkInvariants("after 4 deposits")
	c := rnd()
	// wrong denomination: too little, too much, zero, other pool's amount
	e.deposit(u, 0, qsc(0), c, false)
	e.deposit(u, 0, new(big.Int).Sub(qsc(1), big.NewInt(1)), c, false)
	e.deposit(u, 0, new(big.Int).Add(qsc(1), big.NewInt(1)), c, false)
	e.deposit(u, 0, qsc(10), c, false)
	e.deposit(u, 1, qsc(1), c, false)
	e.deposit(u, 3, qsc(100), c, false)
	// unknown pool
	e.deposit(u, 4, qsc(1), c, false)
	e.deposit(u, 99, qsc(1), c, false)
	// empty commitment
	e.deposit(u, 0, qsc(1), b32{}, false)
	// duplicate commitment in same pool
	first := e.model.notes[0]
	e.deposit(u, 0, qsc(1), commitment(first.ns, first.s, first.recipient), false)
	// same commitment in a different pool is allowed (separate sets)
	e.deposit(u, 1, qsc(10), commitment(first.ns, first.s, first.recipient), true)
	e.model.trees[1].leaves = append(e.model.trees[1].leaves, commitment(first.ns, first.s, first.recipient))
	e.model.notes = append(e.model.notes, &note{pool: 1, ns: first.ns, s: first.s, recipient: first.recipient, index: 1})
	e.model.checkInvariants("after rejections")
	// plain transfer and unknown selector rejected
	e.send(u, &e.pool, qsc(1), nil, false)
	e.send(u, &e.pool, big.NewInt(0), []byte{0xde, 0xad, 0xbe, 0xef}, false)
	e.send(u, &e.pool, qsc(1), []byte{0xde, 0xad, 0xbe, 0xef}, false)
	e.model.checkInvariants("after stray calls")
}

func TestDepositEvent(t *testing.T) {
	e := setup(t)
	nn := &note{pool: 2, ns: rnd(), s: rnd(), recipient: e.users[3].GetAddress()}
	c := commitment(nn.ns, nn.s, nn.recipient)
	rcpt := e.deposit(e.users[1], 2, denom(2), c, true)
	if len(rcpt.Logs) != 1 {
		t.Fatalf("expected 1 log, got %d", len(rcpt.Logs))
	}
	l := rcpt.Logs[0]
	if l.Address != e.pool {
		t.Fatalf("log from %s", l.Address.Hex())
	}
	if len(l.Topics) != 3 {
		t.Fatalf("topics %d", len(l.Topics))
	}
	if !topicIs(l.Topics[0], e.abi.Events["Deposit"].ID) {
		t.Fatal("Deposit event missing")
	}
	if topicUint(l.Topics[1]).Int64() != 2 {
		t.Fatalf("indexed pool %s", topicUint(l.Topics[1]))
	}
	if topicHash(l.Topics[2]) != c {
		t.Fatal("indexed commitment mismatch")
	}
	vals, err := e.abi.Events["Deposit"].Inputs.NonIndexed().Unpack(l.Data)
	if err != nil {
		t.Fatal(err)
	}
	if vals[0].(uint32) != 0 {
		t.Fatalf("leafIndex %v", vals[0])
	}
	if vals[1].(*big.Int).Sign() == 0 {
		t.Fatal("timestamp 0")
	}
	// second deposit gets leafIndex 1
	nn2 := &note{pool: 2, ns: rnd(), s: rnd(), recipient: e.users[3].GetAddress()}
	r2 := e.deposit(e.users[1], 2, denom(2), commitment(nn2.ns, nn2.s, nn2.recipient), true)
	vals, _ = e.abi.Events["Deposit"].Inputs.NonIndexed().Unpack(r2.Logs[0].Data)
	if vals[0].(uint32) != 1 {
		t.Fatalf("second leafIndex %v", vals[0])
	}
}

func TestWithdrawalEvent(t *testing.T) {
	e := setup(t)
	rec := e.users[3].GetAddress()
	n := e.model.deposit(e.users[1], 1, rec)
	r := e.model.withdraw(e.users[2], n, true)
	if len(r.Logs) != 1 || len(r.Logs[0].Topics) != 3 {
		t.Fatalf("unexpected logs %d", len(r.Logs))
	}
	l := r.Logs[0]
	if !topicIs(l.Topics[0], e.abi.Events["Withdrawal"].ID) {
		t.Fatal("Withdrawal event missing")
	}
	if topicUint(l.Topics[1]).Int64() != 1 {
		t.Fatal("pool index")
	}
	if !bytes.Equal(l.Topics[2][:], rec[:]) {
		t.Fatal("indexed recipient mismatch")
	}
	vals, err := e.abi.Events["Withdrawal"].Inputs.NonIndexed().Unpack(l.Data)
	if err != nil {
		t.Fatal(err)
	}
	if vals[0].(b32) != nullifier(n.ns) {
		t.Fatal("nullifier hash in event mismatch")
	}
}

func TestWithdrawHappyPathAllPools(t *testing.T) {
	e := setup(t)
	for p := 0; p < 4; p++ {
		rec := e.users[3].GetAddress()
		n := e.model.deposit(e.users[1], p, rec)
		before := e.bal(rec)
		r := e.model.withdraw(e.users[2], n, true) // submitted by someone else: recipient is fixed
		if r.GasUsed > 400_000 {
			t.Fatalf("withdraw gas high: %d", r.GasUsed)
		}
		if d := new(big.Int).Sub(e.bal(rec), before); d.Cmp(denom(p)) != 0 {
			t.Fatalf("recipient got %s", d)
		}
		if !e.call("nullifierSpent", big.NewInt(int64(p)), nullifier(n.ns))[0].(bool) {
			t.Fatal("nullifier not marked")
		}
		t.Logf("pool %d withdraw gas %d", p, r.GasUsed)
	}
	e.model.checkInvariants("after withdrawals")
}

func TestWithdrawDepositGas(t *testing.T) {
	e := setup(t)
	for i := 0; i < 5; i++ {
		n := &note{pool: 0, ns: rnd(), s: rnd(), recipient: e.users[3].GetAddress()}
		r := e.deposit(e.users[1], 0, qsc(1), commitment(n.ns, n.s, n.recipient), true)
		t.Logf("deposit #%d gas %d", i, r.GasUsed)
		n.index = uint32(i)
		e.model.trees[0].leaves = append(e.model.trees[0].leaves, commitment(n.ns, n.s, n.recipient))
		e.model.notes = append(e.model.notes, n)
	}
}

func TestDoubleSpendAndReplay(t *testing.T) {
	e := setup(t)
	n := e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	e.model.withdraw(e.users[1], n, true)
	// exact replay
	e.model.withdraw(e.users[1], n, false)
	// replay by another sender
	e.model.withdraw(e.users[4], n, false)
	// replay with a newer root
	e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	e.model.withdraw(e.users[1], n, false)
	// same nullifier secret, different secret -> different commitment -> note not found
	root, path := e.model.trees[0].rootAndPath(int(n.index))
	e.send(e.users[1], &e.pool, big.NewInt(0), e.model.withdrawData(n, root, n.index, path, n.recipient, n.ns, rnd(), 0), false)
	e.model.checkInvariants("double spend")
}

func TestWithdrawRejections(t *testing.T) {
	e := setup(t)
	n := e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	m2 := e.model.deposit(e.users[1], 0, e.users[4].GetAddress())
	other := e.model.deposit(e.users[1], 1, e.users[3].GetAddress())
	root, path := e.model.trees[0].rootAndPath(int(n.index))
	W := func(p int, r b32, ns, s b32, rec common.Address, idx uint32, pth [levels]b32) []byte {
		return e.pack("withdraw", big.NewInt(int64(p)), r, ns, s, rec, idx, pth)
	}
	u := e.users[1]
	// recipient zero
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, common.Address{}, n.index, path), false)
	// unknown pool
	e.send(u, &e.pool, big.NewInt(0), W(4, root, n.ns, n.s, n.recipient, n.index, path), false)
	// wrong recipient (redirect attempt)
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, e.users[5].GetAddress(), n.index, path), false)
	// wrong secrets
	e.send(u, &e.pool, big.NewInt(0), W(0, root, rnd(), n.s, n.recipient, n.index, path), false)
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, rnd(), n.recipient, n.index, path), false)
	// unknown root
	e.send(u, &e.pool, big.NewInt(0), W(0, rnd(), n.ns, n.s, n.recipient, n.index, path), false)
	// root from another pool
	r1, _ := e.model.trees[1].rootAndPath(0)
	if r1 != root {
		e.send(u, &e.pool, big.NewInt(0), W(0, r1, n.ns, n.s, n.recipient, n.index, path), false)
	}
	// invalid merkle proof: tampered sibling
	bad := path
	bad[3][0] ^= 1
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, n.recipient, n.index, bad), false)
	// invalid proof: other leaf's path
	_, p2 := e.model.trees[0].rootAndPath(int(m2.index))
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, n.recipient, n.index, p2), false)
	// wrong leaf index
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, n.recipient, m2.index, path), false)
	// leaf index out of range
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, n.recipient, 2, path), false)
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, n.recipient, ^uint32(0), path), false)
	// leaf index alias: index + 2^20 has same low 20 bits; must be rejected as out of range
	e.send(u, &e.pool, big.NewInt(0), W(0, root, n.ns, n.s, n.recipient, n.index+(1<<20), path), false)
	// note from pool 1 withdrawn against pool 0
	e.send(u, &e.pool, big.NewInt(0), W(0, root, other.ns, other.s, other.recipient, 0, path), false)
	// truncated calldata (missing path elements)
	d := W(0, root, n.ns, n.s, n.recipient, n.index, path)
	e.send(u, &e.pool, big.NewInt(0), d[:len(d)-32], false)
	// withdraw with value attached
	e.send(u, &e.pool, qsc(1), W(0, root, n.ns, n.s, n.recipient, n.index, path), false)
	e.model.checkInvariants("withdraw rejections")
	// still withdrawable afterwards
	e.model.withdraw(u, n, true)
	e.model.checkInvariants("after valid withdraw")
}

func TestOldRootsAcceptedUntilHistoryExpires(t *testing.T) {
	e := setup(t)
	n := e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	oldRoot, oldPath := e.model.trees[0].rootAndPath(int(n.index))
	// 99 more deposits: old root still in the 100-entry history
	for i := 0; i < 99; i++ {
		e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	}
	if !e.call("isKnownRoot", big.NewInt(0), oldRoot)[0].(bool) {
		t.Fatal("old root should still be known after 99 deposits")
	}
	// 100th later deposit pushes it out
	e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	if e.call("isKnownRoot", big.NewInt(0), oldRoot)[0].(bool) {
		t.Fatal("old root should have expired after 100 deposits")
	}
	e.send(e.users[1], &e.pool, big.NewInt(0), e.model.withdrawData(n, oldRoot, n.index, oldPath, n.recipient, n.ns, n.s, 0), false)
	// with the current root it works
	e.model.withdraw(e.users[1], n, true)
	e.model.checkInvariants("root history")
}

func TestIsKnownRootEdgeCases(t *testing.T) {
	e := setup(t)
	if e.call("isKnownRoot", big.NewInt(0), b32{})[0].(bool) {
		t.Fatal("zero root must not be known")
	}
	if e.call("isKnownRoot", big.NewInt(7), rnd())[0].(bool) {
		t.Fatal("unknown pool")
	}
	if e.call("isKnownRoot", big.NewInt(0), rnd())[0].(bool) {
		t.Fatal("random root")
	}
}

func deployHelper(e *env, name string) common.Address {
	_, code := loadABI(e.t, "PoolAttackers.hyp", name)
	r := e.send(e.users[0], nil, big.NewInt(0), code, true)
	return r.ContractAddress
}

func TestReentrancyBlocked(t *testing.T) {
	e := setup(t)
	att := deployHelper(e, "ReenterOnPay")
	n := e.model.deposit(e.users[1], 0, att)
	root, path := e.model.trees[0].rootAndPath(int(n.index))
	d, err := e.aabi.Pack("arm", e.pool, big.NewInt(0), root, n.ns, n.s, n.index, path)
	if err != nil {
		t.Fatal(err)
	}
	e.send(e.users[0], &att, big.NewInt(0), d, true)
	// attacker contract is the recipient; when paid it re-enters withdraw.
	// The inner note is already marked spent before payment, and the guard blocks reentry.
	e.model.withdraw(e.users[1], n, true)
	res, err := e.sim.CallContract(context.Background(), qrl.CallMsg{To: &att, Data: func() []byte { d, _ := e.aabi.Pack("reentryReverted"); return d }()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := e.aabi.Unpack("reentryReverted", res)
	if !v[0].(bool) {
		t.Fatal("reentrant withdraw was not reverted")
	}
	res, _ = e.sim.CallContract(context.Background(), qrl.CallMsg{To: &att, Data: func() []byte { d, _ := e.aabi.Pack("reentryReason"); return d }()}, nil)
	v, _ = e.aabi.Unpack("reentryReason", res)
	t.Logf("reentry revert reason: %q", v[0].(string))
	if b := e.bal(att); b.Cmp(qsc(1)) != 0 {
		t.Fatalf("attacker balance %s", b)
	}
	e.model.checkInvariants("reentrancy")
}

func TestRecipientRejectingPaymentRevertsAndNoteStaysSpendable(t *testing.T) {
	e := setup(t)
	rej := deployHelper(e, "RejectPay")
	n := e.model.deposit(e.users[1], 0, rej)
	e.model.withdraw(e.users[1], n, false)
	if e.call("nullifierSpent", big.NewInt(0), nullifier(n.ns))[0].(bool) {
		t.Fatal("nullifier marked despite failed payment")
	}
	e.model.checkInvariants("rejecting recipient")
	// a normal note to a normal address still works
	n2 := e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	e.model.withdraw(e.users[1], n2, true)
}

func TestNoAdminFunctions(t *testing.T) {
	e := setup(t)
	for _, m := range e.abi.Methods {
		l := strings.ToLower(m.Name)
		for _, bad := range []string{"owner", "admin", "pause", "sweep", "upgrade", "set", "transfer"} {
			if strings.Contains(l, bad) {
				t.Fatalf("unexpected admin-like method %s", m.Name)
			}
		}
	}
	for name := range e.abi.Methods {
		t.Log("method:", name)
	}
}

func TestWithdrawToPoolItselfRejected(t *testing.T) {
	e := setup(t)
	// recipient = pool contract: it rejects plain transfers, so the withdrawal reverts and the note stays.
	n := e.model.deposit(e.users[1], 0, e.pool)
	e.model.withdraw(e.users[1], n, false)
	e.model.checkInvariants("recipient = pool")
}

func TestFuzzRandomSequences(t *testing.T) {
	for seed := int64(1); seed <= 4; seed++ {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			e := setup(t)
			rng := rand.New(rand.NewSource(seed))
			ops := 160
			if testing.Short() {
				ops = 40
			}
			stats := map[string]int{}
			for i := 0; i < ops; i++ {
				u := e.users[1+rng.Intn(5)]
				p := rng.Intn(4)
				switch rng.Intn(10) {
				case 0, 1, 2, 3, 4:
					rec := e.users[rng.Intn(6)].GetAddress()
					e.model.deposit(u, p, rec)
					stats["deposit"]++
				case 5, 6, 7:
					var cand []*note
					for _, n := range e.model.notes {
						if !n.withdrawn {
							cand = append(cand, n)
						}
					}
					if len(cand) == 0 {
						continue
					}
					n := cand[rng.Intn(len(cand))]
					e.model.withdraw(u, n, true)
					stats["withdraw"]++
				case 8:
					// double spend attempt
					var cand []*note
					for _, n := range e.model.notes {
						if n.withdrawn {
							cand = append(cand, n)
						}
					}
					if len(cand) == 0 {
						continue
					}
					e.model.withdraw(u, cand[rng.Intn(len(cand))], false)
					stats["double-spend rejected"]++
				case 9:
					// bad deposit
					v := new(big.Int).Add(denom(p), big.NewInt(int64(1+rng.Intn(1000))))
					e.deposit(u, p, v, rnd(), false)
					stats["bad deposit rejected"]++
				}
				e.model.checkInvariants(fmt.Sprintf("seed %d op %d", seed, i))
			}
			t.Logf("seed %d: %v", seed, stats)
		})
	}
}

var _ = binary.BigEndian

// ---------------- extra adversarial / fuzz cases ----------------

func TestMalformedCalldataRejected(t *testing.T) {
	e := setup(t)
	u := e.users[1]
	n := e.model.deposit(u, 0, e.users[3].GetAddress())
	root, path := e.model.trees[0].rootAndPath(int(n.index))
	good := e.model.withdrawData(n, root, n.index, path, n.recipient, n.ns, n.s, 0)
	dep := e.pack("deposit", big.NewInt(0), rnd())
	cases := map[string][]byte{
		"withdraw selector only":        good[:4],
		"withdraw half":                 good[:len(good)/2],
		"withdraw missing last word":    good[:len(good)-32],
		"withdraw short by one byte":    good[:len(good)-1],
		"deposit selector only":         dep[:4],
		"deposit truncated commitment":  dep[:len(dep)-1],
		"deposit missing commitment":    dep[:36],
		"empty calldata with value":     {},
		"one byte selector":             {0x01},
	}
	for name, d := range cases {
		v := big.NewInt(0)
		if strings.HasPrefix(name, "deposit") {
			v = qsc(1)
		}
		e.send(u, &e.pool, v, d, false)
		_ = name
	}
	// trailing garbage after valid calldata is ignored by ABI decoding (standard behaviour); the call still succeeds only once
	e.model.checkInvariants("malformed calldata")
	e.model.withdraw(u, n, true)
	e.model.checkInvariants("after malformed")
}

func TestSameSecretsSecondNoteLockedByNullifier(t *testing.T) {
	e := setup(t)
	u := e.users[1]
	rec := e.users[3].GetAddress()
	ns, s1, s2 := rnd(), rnd(), rnd()
	// two notes sharing the nullifier secret but with different secrets -> different commitments
	for i, s := range []b32{s1, s2} {
		c := commitment(ns, s, rec)
		e.deposit(u, 0, qsc(1), c, true)
		e.model.trees[0].leaves = append(e.model.trees[0].leaves, c)
		e.model.notes = append(e.model.notes, &note{pool: 0, ns: ns, s: s, recipient: rec, index: uint32(i)})
	}
	e.model.withdraw(u, e.model.notes[0], true)
	// documented behaviour: the nullifier is derived from the nullifier secret alone, so reusing it
	// makes the second note unspendable. The UI must generate both secrets at random per note.
	e.model.withdraw(u, e.model.notes[1], false)
	if b := e.bal(e.pool); b.Cmp(qsc(1)) != 0 {
		t.Fatalf("pool balance %s", b)
	}
}

func TestSameNoteInTwoPoolsIndependent(t *testing.T) {
	e := setup(t)
	u := e.users[1]
	rec := e.users[3].GetAddress()
	ns, s := rnd(), rnd()
	c := commitment(ns, s, rec)
	for _, p := range []int{0, 1} {
		e.deposit(u, p, denom(p), c, true)
		e.model.trees[p].leaves = append(e.model.trees[p].leaves, c)
		e.model.notes = append(e.model.notes, &note{pool: p, ns: ns, s: s, recipient: rec, index: 0})
	}
	e.model.withdraw(u, e.model.notes[0], true)
	// nullifiers are tracked per pool: the 10 QSC note is still withdrawable
	e.model.withdraw(u, e.model.notes[1], true)
	e.model.checkInvariants("same note two pools")
}

func TestRootHistoryWrapsAround(t *testing.T) {
	e := setup(t)
	u := e.users[1]
	rec := e.users[3].GetAddress()
	first := e.model.deposit(u, 0, rec)
	for i := 0; i < 230; i++ {
		e.model.deposit(u, 0, rec)
	}
	// history wrapped more than twice; every root older than the last 100 must be rejected
	for k := 1; k <= 131; k++ {
		r, _ := e.model.trees[0].rootAndPath(0)
		_ = r
		// recompute root as of leaf k-1 by rebuilding prefix
		prefix := &tree{leaves: append([]b32{}, e.model.trees[0].leaves[:k]...), zeros: e.model.trees[0].zeros}
		pr, _ := prefix.rootAndPath(0)
		known := e.call("isKnownRoot", big.NewInt(0), pr)[0].(bool)
		total := len(e.model.trees[0].leaves)
		shouldKnow := total-k < 100
		if known != shouldKnow {
			t.Fatalf("root after %d deposits: known=%v want %v (total %d)", k, known, shouldKnow, total)
		}
	}
	e.model.withdraw(u, first, true)
	e.model.checkInvariants("history wrap")
}

func TestFrontRunCannotRedirect(t *testing.T) {
	e := setup(t)
	n := e.model.deposit(e.users[1], 0, e.users[3].GetAddress())
	root, path := e.model.trees[0].rootAndPath(int(n.index))
	// attacker copies the published secrets from a pending withdrawal and changes the recipient
	e.send(e.users[5], &e.pool, big.NewInt(0), e.model.withdrawData(n, root, n.index, path, e.users[5].GetAddress(), n.ns, n.s, 0), false)
	// attacker submits the honest withdrawal first: funds still go to the bound recipient
	before := e.bal(n.recipient)
	attBefore := e.bal(e.users[5].GetAddress())
	e.model.withdraw(e.users[5], n, true)
	if new(big.Int).Sub(e.bal(n.recipient), before).Cmp(qsc(1)) != 0 {
		t.Fatal("recipient not paid")
	}
	if e.bal(e.users[5].GetAddress()).Cmp(attBefore) >= 0 {
		t.Fatal("attacker should only have paid gas")
	}
	e.model.checkInvariants("frontrun")
}

func FuzzWithdrawCalldata(f *testing.F) {
	f.Add([]byte{0x00}, uint8(0))
	f.Add(bytes.Repeat([]byte{0xff}, 4+32*27), uint8(3))
	e := setupF(f)
	u := e.users[1]
	n := e.model.deposit(u, 0, e.users[3].GetAddress())
	root, path := e.model.trees[0].rootAndPath(int(n.index))
	good := e.model.withdrawData(n, root, n.index, path, n.recipient, n.ns, n.s, 0)
	f.Add(good, uint8(0))
	startBal := e.bal(e.pool)
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		d := append([]byte{}, data...)
		if mode&1 == 1 && len(d) >= 4 {
			copy(d, good[:4]) // keep the withdraw selector so decoding is exercised
		}
		if mode&2 == 2 && len(d) == len(good) {
			// mutate a few bytes of an otherwise valid withdrawal
			for i := 0; i < int(mode>>4)+1; i++ {
				d[(int(mode)*7+i*131)%len(d)] ^= byte(mode | 1)
			}
		}
		ctx := context.Background()
		nonce, _ := e.sim.PendingNonceAt(ctx, u.GetAddress())
		head, _ := e.sim.HeaderByNumber(ctx, nil)
		tip := big.NewInt(1_000_000_000)
		feeCap := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
		tx, err := types.SignNewTx(u, types.NewZondSigner(big.NewInt(1337)), &types.DynamicFeeTx{
			ChainID: big.NewInt(1337), Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: 8_000_000, To: &e.pool, Value: big.NewInt(int64(mode & 4)), Data: d})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.sim.SendTransaction(ctx, tx); err != nil {
			return
		}
		e.sim.Commit()
		r, _ := e.sim.TransactionReceipt(ctx, tx.Hash())
		if r.Status == 1 {
			if !bytes.Equal(d, good) {
				// success is only allowed for the exact valid withdrawal (or with ignored trailing bytes)
				if !(len(d) > len(good) && bytes.Equal(d[:len(good)], good) && mode&4 == 0) {
					t.Fatalf("unexpected successful call with mutated calldata (%d bytes)", len(d))
				}
			}
			n.withdrawn = true
		}
		// funds never leave except to the bound recipient through a valid withdrawal
		if b := e.bal(e.pool); b.Cmp(startBal) > 0 || (b.Sign() != 0 && b.Cmp(qsc(1)) != 0) {
			t.Fatalf("pool balance changed unexpectedly: %s", b)
		}
		if n.withdrawn {
			if b := e.bal(e.pool); b.Sign() != 0 {
				t.Fatalf("withdrawn but pool holds %s", b)
			}
		}
	})
}
