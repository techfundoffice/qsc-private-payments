// Mainnet driver for QSCNotePool. Never prints keys or note secrets.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	qrl "github.com/theQRL/go-qrl"
	"github.com/theQRL/go-qrl/accounts/abi"
	"github.com/theQRL/go-qrl/accounts/keystore"
	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/core/types"
	"github.com/theQRL/go-qrl/crypto"
	"github.com/theQRL/go-qrl/crypto/pqcrypto/wallet"
	"github.com/theQRL/go-qrl/qrlclient"
)

const rpcURL = "https://quantum-solution-coin-explorer.webmaster-bc8.workers.dev/rpc/mainnet"

type b32 = [32]byte

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadABI() (abi.ABI, []byte) {
	b, err := os.ReadFile("../contracts/build.json")
	must(err)
	var out struct {
		Contracts map[string]map[string]struct {
			ABI  json.RawMessage
			QRVM struct{ Bytecode struct{ Object string } }
		}
	}
	must(json.Unmarshal(b, &out))
	art := out.Contracts["QSCNotePool.hyp"]["QSCNotePool"]
	a, err := abi.JSON(strings.NewReader(string(art.ABI)))
	must(err)
	return a, common.FromHex(art.QRVM.Bytecode.Object)
}

func keyFromFile(kf string) wallet.Wallet {
	kj, err := os.ReadFile(kf)
	must(err)
	pw, err := os.ReadFile(kf + ".pass")
	if err != nil {
		pw, err = os.ReadFile(strings.TrimSuffix(kf, ".keyfile") + ".pass")
		must(err)
	}
	k, err := keystore.DecryptKey(kj, strings.TrimSpace(string(pw)))
	must(err)
	return k.Wallet
}

func signer() wallet.Wallet {
	if kf := os.Getenv("KEYFILE"); kf != "" {
		return keyFromFile(kf)
	}
	must(fmt.Errorf("set KEYFILE env var to a QRL/QSC keystore path"))
	return nil
}

var c *qrlclient.Client
var cid *big.Int

func send(w wallet.Wallet, to *common.Address, value *big.Int, data []byte, label string) *types.Receipt {
	ctx := context.Background()
	nonce, err := c.PendingNonceAt(ctx, w.GetAddress())
	must(err)
	tip, err := c.SuggestGasTipCap(ctx)
	must(err)
	head, err := c.HeaderByNumber(ctx, nil)
	must(err)
	gas, err := c.EstimateGas(ctx, qrl.CallMsg{From: w.GetAddress(), To: to, Value: value, Data: data})
	if err != nil {
		fmt.Printf("%s: estimate failed (would revert?): %v\n", label, err)
		if os.Getenv("EXPECT_REVERT") == "" {
			os.Exit(2)
		}
		gas = 1_000_000
	} else if os.Getenv("EXPECT_REVERT") != "" {
		fmt.Printf("%s: WARNING estimate succeeded, expected revert\n", label)
	}
	feeCap := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
	tx, err := types.SignNewTx(w, types.NewZondSigner(cid), &types.DynamicFeeTx{ChainID: cid, Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: gas*13/10 + 5000, To: to, Value: value, Data: data})
	must(err)
	must(c.SendTransaction(ctx, tx))
	for i := 0; i < 150; i++ {
		r, err := c.TransactionReceipt(ctx, tx.Hash())
		if err == nil && r != nil {
			ca := ""
			if to == nil {
				ca = " contract=" + r.ContractAddress.Hex()
			}
			fmt.Printf("%s: tx %s status %d block %d gasUsed %d%s\n", label, tx.Hash().Hex(), r.Status, r.BlockNumber.Uint64(), r.GasUsed, ca)
			return r
		}
		time.Sleep(2 * time.Second)
	}
	must(fmt.Errorf("timeout waiting for %s", tx.Hash().Hex()))
	return nil
}

type noteFile struct {
	NS        string
	S         string
	Recipient string
	Pool      int
}

func keccak(parts ...[]byte) b32 {
	var o b32
	copy(o[:], crypto.Keccak256(parts...))
	return o
}

func h2b(s string) b32 {
	var o b32
	b, _ := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if len(b) > 32 {
		b = b[:32]
	}
	copy(o[:], b)
	return o
}

func callView(pool common.Address, a abi.ABI, m string, args ...any) []any {
	d, err := a.Pack(m, args...)
	must(err)
	res, err := c.CallContract(context.Background(), qrl.CallMsg{To: &pool, Data: d}, nil)
	must(err)
	v, err := a.Unpack(m, res)
	must(err)
	return v
}

func treeRootPath(leaves []b32, idx int) (b32, [20]b32) {
	var zeros [20]b32
	z := keccak([]byte("QSCNotePool empty leaf"))
	for i := 0; i < 20; i++ {
		zeros[i] = z
		z = keccak(z[:], z[:])
	}
	layer := append([]b32{}, leaves...)
	var path [20]b32
	cur := idx
	for l := 0; l < 20; l++ {
		sib := cur ^ 1
		if sib < len(layer) {
			path[l] = layer[sib]
		} else {
			path[l] = zeros[l]
		}
		var next []b32
		for i := 0; i < len(layer); i += 2 {
			r := zeros[l]
			if i+1 < len(layer) {
				r = layer[i+1]
			}
			next = append(next, keccak(layer[i][:], r[:]))
		}
		if len(next) == 0 {
			next = []b32{keccak(zeros[l][:], zeros[l][:])}
		}
		layer = next
		cur /= 2
	}
	return layer[0], path
}

type rawLog struct {
	Topics      []string
	Data        string
	BlockNumber string
}

func allLogs(pool common.Address) []rawLog {
	head, err := c.BlockNumber(context.Background())
	must(err)
	var logs []rawLog
	for from := uint64(120570); from <= head; from += 2000 {
		to := from + 1999
		if to > head {
			to = head
		}
		q := map[string]any{"address": pool.Hex(), "fromBlock": fmt.Sprintf("0x%x", from), "toBlock": fmt.Sprintf("0x%x", to)}
		var part []rawLog
		must(c.Client().Call(&part, "eth_getLogs", q))
		logs = append(logs, part...)
	}
	return logs
}

func leavesOf(pool common.Address, a abi.ABI, p int) []b32 {
	depID := a.Events["Deposit"].ID
	logs := allLogs(pool)
	out := []b32{}
	for _, l := range logs {
		if len(l.Topics) < 3 {
			continue
		}
		t0 := strings.TrimPrefix(l.Topics[0], "0x")
		if !strings.HasPrefix(t0, hex.EncodeToString(depID[:])) {
			continue
		}
		pv, _ := new(big.Int).SetString(strings.TrimPrefix(l.Topics[1], "0x"), 16)
		if int(pv.Int64()) != p {
			continue
		}
		d := common.FromHex(l.Data)
		idx := new(big.Int).SetBytes(d[:32]).Uint64()
		for uint64(len(out)) <= idx {
			out = append(out, b32{})
		}
		out[idx] = h2b(l.Topics[2])
	}
	return out
}

func main() {
	var err error
	c, err = qrlclient.Dial(rpcURL)
	must(err)
	ctx := context.Background()
	cid, err = c.ChainID(ctx)
	must(err)
	if cid.Int64() != 7217 {
		must(fmt.Errorf("wrong chain %s", cid))
	}
	a, code := loadABI()
	cmd := os.Args[1]
	switch cmd {
	case "newkey":
		w, err := wallet.Generate(wallet.ML_DSA_87)
		must(err)
		pw := make([]byte, 24)
		rand.Read(pw)
		pws := hex.EncodeToString(pw)
		kj, err := keystore.EncryptKey(&keystore.Key{Wallet: w, Address: w.GetAddress()}, pws, 3, 32*1024, 4)
		must(err)
		must(os.WriteFile(os.Args[2], kj, 0600))
		must(os.WriteFile(os.Args[2]+".pass", []byte(pws), 0600))
		fmt.Println("throwaway address", common.Address(w.GetAddress()).Hex())
	case "deploy":
		send(signer(), nil, big.NewInt(0), code, "deploy")
	case "newnote":
		rec := common.MustParseAddress(os.Args[2])
		var ns, s b32
		rand.Read(ns[:])
		rand.Read(s[:])
		nf := noteFile{NS: hex.EncodeToString(ns[:]), S: hex.EncodeToString(s[:]), Recipient: rec.Hex()}
		b, _ := json.Marshal(nf)
		must(os.WriteFile(os.Args[3], b, 0600))
		cm := keccak(ns[:], s[:], rec[:])
		fmt.Println("commitment 0x" + hex.EncodeToString(cm[:]))
	case "fund":
		to := common.MustParseAddress(os.Args[2])
		mwei, ok := new(big.Int).SetString(os.Args[3], 10)
		if !ok || mwei.Int64() > 5000 {
			must(fmt.Errorf("bad amount"))
		}
		send(signer(), &to, new(big.Int).Mul(mwei, big.NewInt(1e15)), nil, "fund")
	case "deposit", "withdraw":
		w := signer()
		pool := common.MustParseAddress(os.Args[2])
		nb, err := os.ReadFile(os.Args[3])
		must(err)
		var nf noteFile
		must(json.Unmarshal(nb, &nf))
		ns, s := h2b(nf.NS), h2b(nf.S)
		rec := common.MustParseAddress(nf.Recipient)
		cm := keccak(ns[:], s[:], rec[:])
		if cmd == "deposit" {
			d, err := a.Pack("deposit", big.NewInt(int64(nf.Pool)), cm)
			must(err)
			den := new(big.Int).Mul(big.NewInt([]int64{1, 10, 100, 1000}[nf.Pool]), big.NewInt(1e18))
			send(w, &pool, den, d, "deposit")
			return
		}
		leaves := leavesOf(pool, a, nf.Pool)
		idx := -1
		for i, l := range leaves {
			if l == cm {
				idx = i
			}
		}
		if idx < 0 {
			must(fmt.Errorf("commitment not found in %d leaves", len(leaves)))
		}
		root, path := treeRootPath(leaves, idx)
		cr := callView(pool, a, "currentRoot", big.NewInt(int64(nf.Pool)))[0].([32]byte)
		if cr != root {
			must(fmt.Errorf("local root != chain root"))
		}
		d, err := a.Pack("withdraw", big.NewInt(int64(nf.Pool)), root, ns, s, rec, uint32(idx), path)
		must(err)
		send(w, &pool, big.NewInt(0), d, "withdraw")
	case "logs":
		pool := common.MustParseAddress(os.Args[2])
		for _, l := range allLogs(pool) {
			fmt.Println("block", l.BlockNumber, "topic0", l.Topics[0][:20]+"...", "ntopics", len(l.Topics))
		}
	case "status":
		pool := common.MustParseAddress(os.Args[2])
		bal, err := c.BalanceAt(ctx, pool, nil)
		must(err)
		bc, _ := c.CodeAt(ctx, pool, nil)
		fmt.Println("code bytes", len(bc))
		fmt.Println("pool contract balance wei", bal)
		for p := 0; p < 4; p++ {
			fmt.Printf("pool %d nextIndex %v deposits %v withdrawals %v\n", p, callView(pool, a, "nextIndex", big.NewInt(int64(p)))[0], callView(pool, a, "deposits", big.NewInt(int64(p)))[0], callView(pool, a, "withdrawals", big.NewInt(int64(p)))[0])
		}
	case "nullifier":
		pool := common.MustParseAddress(os.Args[2])
		nb, err := os.ReadFile(os.Args[3])
		must(err)
		var nf noteFile
		must(json.Unmarshal(nb, &nf))
		ns := h2b(nf.NS)
		nh := keccak([]byte("nullifier"), ns[:])
		fmt.Println("nullifier spent:", callView(pool, a, "nullifierSpent", big.NewInt(int64(nf.Pool)), nh)[0])
	case "bal":
		b, err := c.BalanceAt(ctx, common.MustParseAddress(os.Args[2]), nil)
		must(err)
		f := new(big.Float).Quo(new(big.Float).SetInt(b), big.NewFloat(1e18))
		fmt.Println(os.Args[2][:12], "balance", f.Text('f', 6), "QSC")
	}
}
