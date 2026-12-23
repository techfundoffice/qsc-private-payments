package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"math/big"
	mrand "math/rand"
	"os"
	"strings"
	"testing"
	"time"

	qrl "github.com/theQRL/go-qrl"
	"github.com/theQRL/go-qrl/accounts/abi"
	"github.com/theQRL/go-qrl/accounts/abi/bind/backends"
	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/core"
	"github.com/theQRL/go-qrl/core/types"
	pqwallet "github.com/theQRL/go-qrl/crypto/pqcrypto/wallet"

	prover "qsczk"
)

type env struct {
	t        testing.TB
	sim      *backends.SimulatedBackend
	vabi     abi.ABI
	pabi     abi.ABI
	verifier common.Address
	pool     common.Address
	users    []pqwallet.Wallet
	chainID  uint64
}

func loadArtifact(t testing.TB, file, name string) (abi.ABI, []byte) {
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

func newKey(t testing.TB) pqwallet.Wallet {
	w, err := pqwallet.Generate(pqwallet.ML_DSA_87)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func qsc(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }

func setupV2(t testing.TB) *env {
	vabi, vcode := loadArtifact(t, "QSCStarkVerifier.hyp", "QSCStarkVerifier")
	pabi, pcode := loadArtifact(t, "QSCNotePoolV2.hyp", "QSCNotePoolV2")

	alloc := core.GenesisAlloc{}
	var users []pqwallet.Wallet
	for i := 0; i < 6; i++ {
		u := newKey(t)
		users = append(users, u)
		alloc[u.GetAddress()] = core.GenesisAccount{Balance: new(big.Int).Mul(big.NewInt(1_000_000), big.NewInt(1e18))}
	}
	sim := backends.NewSimulatedBackend(alloc, 20_000_000)
	t.Cleanup(func() { _ = sim.Close() })

	e := &env{t: t, sim: sim, vabi: vabi, pabi: pabi, users: users, chainID: 1337}

	// Deploy QSCStarkVerifier
	rv := e.send(users[0], nil, big.NewInt(0), vcode, true)
	e.verifier = rv.ContractAddress
	t.Logf("Deployed QSCStarkVerifier at %s (gas %d)", e.verifier.Hex(), rv.GasUsed)

	// Deploy QSCNotePoolV2(verifier)
	ctorArgs, err := pabi.Pack("", e.verifier)
	if err != nil {
		t.Fatal(err)
	}
	rp := e.send(users[0], nil, big.NewInt(0), append(pcode, ctorArgs...), true)
	e.pool = rp.ContractAddress
	t.Logf("Deployed QSCNotePoolV2 at %s (gas %d)", e.pool.Hex(), rp.GasUsed)
	return e
}

func (e *env) send(w pqwallet.Wallet, to *common.Address, value *big.Int, data []byte, expectOK bool) *types.Receipt {
	ctx := context.Background()
	nonce, err := e.sim.PendingNonceAt(ctx, w.GetAddress())
	if err != nil {
		e.t.Fatal(err)
	}
	tx, err := types.SignNewTx(w, types.NewZondSigner(big.NewInt(int64(e.chainID))), &types.DynamicFeeTx{
		ChainID:   big.NewInt(int64(e.chainID)),
		Nonce:     nonce,
		GasTipCap: big.NewInt(1),
		GasFeeCap: big.NewInt(1e12),
		Gas:       19_500_000,
		To:        to,
		Value:     value,
		Data:      data,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.sim.SendTransaction(ctx, tx); err != nil {
		e.t.Fatalf("SendTransaction: %v", err)
	}
	e.sim.Commit()
	r, err := e.sim.TransactionReceipt(ctx, tx.Hash())
	if err != nil {
		e.t.Fatalf("TransactionReceipt: %v", err)
	}
	if expectOK && r.Status != 1 {
		e.t.Fatalf("expected tx success, got revert (gasUsed=%d)", r.GasUsed)
	}
	if !expectOK && r.Status != 0 {
		e.t.Fatalf("expected tx revert, got success (gasUsed=%d)", r.GasUsed)
	}
	return r
}

func (e *env) call(to common.Address, data []byte) ([]byte, error) {
	return e.sim.CallContract(context.Background(), qrl.CallMsg{To: &to, Data: data}, nil)
}

type p2Tree struct {
	leaves [][4]prover.Fp
	zeros  [prover.MerkleDepth][4]prover.Fp
}

func newP2Tree() *p2Tree {
	tr := &p2Tree{}
	cur := prover.EmptyLeaf
	for i := 0; i < prover.MerkleDepth; i++ {
		tr.zeros[i] = cur
		cur = prover.Poseidon2Hash2(cur, cur)
	}
	return tr
}

func (tr *p2Tree) insert(leaf [4]prover.Fp) int {
	idx := len(tr.leaves)
	tr.leaves = append(tr.leaves, leaf)
	return idx
}

func (tr *p2Tree) rootAndPath(leafIdx int) ([4]prover.Fp, [prover.MerkleDepth][4]prover.Fp, [prover.MerkleDepth]uint8) {
	var sibs [prover.MerkleDepth][4]prover.Fp
	var bits [prover.MerkleDepth]uint8
	level := make([][4]prover.Fp, len(tr.leaves))
	copy(level, tr.leaves)
	curIdx := leafIdx
	for lvl := 0; lvl < prover.MerkleDepth; lvl++ {
		sibIdx := curIdx ^ 1
		if sibIdx < len(level) {
			sibs[lvl] = level[sibIdx]
		} else {
			sibs[lvl] = tr.zeros[lvl]
		}
		bits[lvl] = uint8(curIdx & 1)
		nextLen := (len(level) + 1) / 2
		next := make([][4]prover.Fp, nextLen)
		for i := 0; i < nextLen; i++ {
			l := level[2*i]
			r := tr.zeros[lvl]
			if 2*i+1 < len(level) {
				r = level[2*i+1]
			}
			next[i] = prover.Poseidon2Hash2(l, r)
		}
		level = next
		curIdx >>= 1
	}
	return level[0], sibs, bits
}

func randDigest() [4]prover.Fp {
	var d [4]prover.Fp
	var b [8]byte
	for i := 0; i < 4; i++ {
		for {
			_, _ = rand.Read(b[:])
			v := binary.BigEndian.Uint64(b[:])
			if v < prover.P {
				d[i] = prover.Fp(v)
				break
			}
		}
	}
	return d
}

func TestPoseidon2MatchesOnChain(t *testing.T) {
	e := setupV2(t)
	a := randDigest()
	b := randDigest()
	want := prover.DigestToBytes32(prover.Poseidon2Hash2(a, b))

	data, err := e.pabi.Pack("poseidon2Hash2", prover.DigestToBytes32(a), prover.DigestToBytes32(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.call(e.pool, data)
	if err != nil {
		t.Fatalf("call poseidon2Hash2: %v", err)
	}
	var got [32]byte
	if err := e.pabi.UnpackIntoInterface(&got, "poseidon2Hash2", out); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Poseidon2 mismatch: on-chain %x != go %x", got, want)
	}
	t.Logf("Poseidon2 on-chain matches Go bit-for-bit: %x", got)
}

func TestPrivateWithdrawAndAttacks(t *testing.T) {
	e := setupV2(t)
	tree := newP2Tree()

	type note struct {
		ns, sec, cm [4]prover.Fp
		idx         int
	}
	var notes []note
	for i := 0; i < 3; i++ {
		ns := randDigest()
		sec := randDigest()
		cm := prover.ComputeCommitment(ns, sec)
		idx := tree.insert(cm)
		notes = append(notes, note{ns: ns, sec: sec, cm: cm, idx: idx})

		depData, err := e.pabi.Pack("deposit", big.NewInt(0), prover.DigestToBytes32(cm))
		if err != nil {
			t.Fatal(err)
		}
		r := e.send(e.users[1+i], &e.pool, qsc(1), depData, true)
		if i == 0 {
			t.Logf("Deposit #0 gas: %d", r.GasUsed)
		}
	}

	rootData, _ := e.pabi.Pack("currentRoot", big.NewInt(0))
	out, err := e.call(e.pool, rootData)
	if err != nil {
		t.Fatal(err)
	}
	var onChainRoot [32]byte
	_ = e.pabi.UnpackIntoInterface(&onChainRoot, "currentRoot", out)

	target := notes[1]
	root, sibs, bits := tree.rootAndPath(target.idx)
	if prover.DigestToBytes32(root) != onChainRoot {
		t.Fatalf("root mismatch: local %x != on-chain %x", prover.DigestToBytes32(root), onChainRoot)
	}

	recipient := e.users[5].GetAddress()
	nh := prover.ComputeNullifierHash(target.ns)

	pub := &prover.PublicInputs{
		ChainID:       e.chainID,
		PoolAddress:   e.pool,
		Pool:          0,
		Root:          root,
		NullifierHash: nh,
		Recipient:     recipient,
		Fee:           0,
	}
	wit := &prover.Witness{
		NullifierSecret: target.ns,
		Secret:          target.sec,
		Siblings:        sibs,
		PathBits:        bits,
	}

	t0 := time.Now()
	proof, err := prover.Prove(pub, wit)
	if err != nil {
		t.Fatalf("Prove failed: %v", err)
	}
	proveDur := time.Since(t0)
	proofBytes := proof.MarshalBinary()
	t.Logf("STARK Proof generated in %v, size = %d bytes (%.2f KB)", proveDur, len(proofBytes), float64(len(proofBytes))/1024.0)

	rootB := prover.DigestToBytes32(root)
	nhB := prover.DigestToBytes32(nh)

	// 1a. Random/forged proof
	randProof := make([]byte, len(proofBytes))
	_, _ = rand.Read(randProof)
	wBadRand, _ := e.pabi.Pack("withdraw", big.NewInt(0), rootB, nhB, recipient, big.NewInt(0), randProof)
	e.send(e.users[4], &e.pool, big.NewInt(0), wBadRand, false)

	// 1b. Unknown root
	badRoot := rootB
	badRoot[31] ^= 1
	wBadRoot, _ := e.pabi.Pack("withdraw", big.NewInt(0), badRoot, nhB, recipient, big.NewInt(0), proofBytes)
	e.send(e.users[4], &e.pool, big.NewInt(0), wBadRoot, false)

	// 1c. Changed recipient
	attacker := e.users[4].GetAddress()
	wBadRec, _ := e.pabi.Pack("withdraw", big.NewInt(0), rootB, nhB, attacker, big.NewInt(0), proofBytes)
	e.send(e.users[4], &e.pool, big.NewInt(0), wBadRec, false)

	// 1d. Changed denomination (pool 1 instead of pool 0)
	wBadPool, _ := e.pabi.Pack("withdraw", big.NewInt(1), rootB, nhB, recipient, big.NewInt(0), proofBytes)
	e.send(e.users[4], &e.pool, big.NewInt(0), wBadPool, false)

	// 1e. Tampered nullifierHash
	badNH := nhB
	badNH[31] ^= 1
	wBadNH, _ := e.pabi.Pack("withdraw", big.NewInt(0), rootB, badNH, recipient, big.NewInt(0), proofBytes)
	e.send(e.users[4], &e.pool, big.NewInt(0), wBadNH, false)

	// 1f. Non-zero fee
	wBadFee, _ := e.pabi.Pack("withdraw", big.NewInt(0), rootB, nhB, recipient, big.NewInt(1), proofBytes)
	e.send(e.users[4], &e.pool, big.NewInt(0), wBadFee, false)

	// 1g. Fuzz 30 random byte flips on-chain via CallContract
	rng := mrand.New(mrand.NewSource(2026))
	for i := 0; i < 30; i++ {
		mut := make([]byte, len(proofBytes))
		copy(mut, proofBytes)
		pos := rng.Intn(len(mut))
		mut[pos] ^= byte(1 + rng.Intn(255))
		vData, _ := e.vabi.Pack("verifyProof", big.NewInt(int64(e.chainID)), e.pool, big.NewInt(0), rootB, nhB, recipient, big.NewInt(0), mut)
		res, err := e.call(e.verifier, vData)
		if err == nil {
			var ok bool
			if uerr := e.vabi.UnpackIntoInterface(&ok, "verifyProof", res); uerr == nil && ok {
				t.Fatalf("ON-CHAIN FUZZ FAILED at iter %d (offset %d): accepted mutated proof!", i, pos)
			}
		}
	}
	t.Log("All negative tests + 30 on-chain fuzz mutations REJECTED!")

	// 2. VALID PRIVATE WITHDRAWAL!
	balBefore, _ := e.sim.BalanceAt(context.Background(), recipient, nil)
	wValid, err := e.pabi.Pack("withdraw", big.NewInt(0), rootB, nhB, recipient, big.NewInt(0), proofBytes)
	if err != nil {
		t.Fatal(err)
	}
	rW := e.send(e.users[4], &e.pool, big.NewInt(0), wValid, true)
	balAfter, _ := e.sim.BalanceAt(context.Background(), recipient, nil)
	diff := new(big.Int).Sub(balAfter, balBefore)
	if diff.Cmp(qsc(1)) != 0 {
		t.Fatalf("recipient balance diff = %s, want 1 QSC", diff.String())
	}
	t.Logf("VALID PRIVATE WITHDRAWAL PASSED! Gas used: %d (%.1f%% of 20M block limit)", rW.GasUsed, float64(rW.GasUsed)*100.0/20_000_000.0)

	// 3. DOUBLE-SPEND ATTEMPT (reused nullifier) MUST REVERT!
	e.send(e.users[4], &e.pool, big.NewInt(0), wValid, false)
	t.Log("Double-spend attempt REJECTED!")
}
