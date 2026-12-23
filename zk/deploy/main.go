// Mainnet deployer & live verifier for QSCNotePoolV2 + QSCStarkVerifier (chain 7217).
// Never prints keys or note secrets.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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
	"github.com/theQRL/go-qrl/crypto/pqcrypto/wallet"
	"github.com/theQRL/go-qrl/qrlclient"

	prover "qsczk"
)

const rpcURL = "http://127.0.0.1:27545"

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadArtifact(file, name string) (abi.ABI, []byte) {
	b, err := os.ReadFile("../contracts/build.json")
	must(err)
	var out struct {
		Contracts map[string]map[string]struct {
			ABI  json.RawMessage `json:"abi"`
			QRVM struct {
				Bytecode struct{ Object string } `json:"bytecode"`
			} `json:"qrvm"`
		} `json:"contracts"`
	}
	must(json.Unmarshal(b, &out))
	art := out.Contracts[file][name]
	a, err := abi.JSON(strings.NewReader(string(art.ABI)))
	must(err)
	return a, common.FromHex(art.QRVM.Bytecode.Object)
}

func signer() wallet.Wallet {
	kf := "/workspace/quantum-coin/secrets/mainnet/deployer.keyfile"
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

func sendTx(c *qrlclient.Client, cid *big.Int, w wallet.Wallet, to *common.Address, value *big.Int, data []byte, expectRevert bool, label string) *types.Receipt {
	ctx := context.Background()
	nonce, err := c.PendingNonceAt(ctx, w.GetAddress())
	must(err)
	tip, err := c.SuggestGasTipCap(ctx)
	must(err)
	head, err := c.HeaderByNumber(ctx, nil)
	must(err)

	gas, err := c.EstimateGas(ctx, qrl.CallMsg{From: w.GetAddress(), To: to, Value: value, Data: data})
	if err != nil {
		if !expectRevert {
			fmt.Fprintf(os.Stderr, "%s: EstimateGas failed: %v\n", label, err)
			os.Exit(2)
		}
		fmt.Printf("%s: EstimateGas reverted as expected (%v), sending with 500000 gas to record on-chain revert...\n", label, err)
		gas = 500_000
	} else {
		if expectRevert {
			fmt.Fprintf(os.Stderr, "%s: ERROR EstimateGas succeeded when revert expected!\n", label)
			os.Exit(3)
		}
		gas = gas*12/10 + 50_000
		if gas > 19_500_000 {
			gas = 19_500_000
		}
	}

	feeCap := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
	if feeCap.Cmp(big.NewInt(1e9)) < 0 {
		feeCap = big.NewInt(1e9)
	}
	tx, err := types.SignNewTx(w, types.NewZondSigner(cid), &types.DynamicFeeTx{
		ChainID:   cid,
		Nonce:     nonce,
		GasTipCap: tip,
		GasFeeCap: feeCap,
		Gas:       gas,
		To:        to,
		Value:     value,
		Data:      data,
	})
	must(err)
	must(c.SendTransaction(ctx, tx))
	fmt.Printf("%s: broadcast tx %s (gasLimit=%d)\n", label, tx.Hash().Hex(), gas)

	for i := 0; i < 120; i++ {
		r, err := c.TransactionReceipt(ctx, tx.Hash())
		if err == nil && r != nil {
			fmt.Printf("%s: mined block=%d status=%d gasUsed=%d tx=%s\n", label, r.BlockNumber.Uint64(), r.Status, r.GasUsed, tx.Hash().Hex())
			if !expectRevert && r.Status != 1 {
				fmt.Fprintf(os.Stderr, "%s: tx reverted on-chain!\n", label)
				os.Exit(4)
			}
			if expectRevert && r.Status != 0 {
				fmt.Fprintf(os.Stderr, "%s: tx succeeded when revert expected!\n", label)
				os.Exit(5)
			}
			return r
		}
		time.Sleep(2 * time.Second)
	}
	fmt.Fprintf(os.Stderr, "%s: timed out waiting for receipt\n", label)
	os.Exit(6)
	return nil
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

func main() {
	ctx := context.Background()
	c, err := qrlclient.Dial(rpcURL)
	must(err)
	cid, err := c.ChainID(ctx)
	must(err)
	w := signer()
	bal, err := c.BalanceAt(ctx, w.GetAddress(), nil)
	must(err)
	fmt.Printf("Connected to QSC chain %s | deployer=%s | balance=%.4f QSC\n",
		cid.String(), common.Address(w.GetAddress()).Hex(), new(big.Float).Quo(new(big.Float).SetInt(bal), big.NewFloat(1e18)))

	vabi, vcode := loadArtifact("QSCStarkVerifier.hyp", "QSCStarkVerifier")
	pabi, pcode := loadArtifact("QSCNotePoolV2.hyp", "QSCNotePoolV2")
	_ = vabi

	// 1. Deploy QSCStarkVerifier
	rv := sendTx(c, cid, w, nil, big.NewInt(0), vcode, false, "deploy-verifier")
	verifierAddr := rv.ContractAddress
	fmt.Printf("QSCStarkVerifier address: %s\n", verifierAddr.Hex())

	// 2. Deploy QSCNotePoolV2(verifier)
	ctorArgs, err := pabi.Pack("", verifierAddr)
	must(err)
	rp := sendTx(c, cid, w, nil, big.NewInt(0), append(pcode, ctorArgs...), false, "deploy-poolv2")
	poolAddr := rp.ContractAddress
	fmt.Printf("QSCNotePoolV2 address: %s\n", poolAddr.Hex())

	// 3. Deposit 1 QSC (pool 0)
	ns := randDigest()
	sec := randDigest()
	cm := prover.ComputeCommitment(ns, sec)
	nh := prover.ComputeNullifierHash(ns)
	cmB := prover.DigestToBytes32(cm)
	nhB := prover.DigestToBytes32(nh)

	oneQSC := new(big.Int).Mul(big.NewInt(1), big.NewInt(1e18))
	depData, err := pabi.Pack("deposit", big.NewInt(0), cmB)
	must(err)
	rDep := sendTx(c, cid, w, &poolAddr, oneQSC, depData, false, "deposit-1qsc")

	// Build local Merkle path for leaf 0 (all siblings are zeros[0..19])
	var sibs [prover.MerkleDepth][4]prover.Fp
	var bits [prover.MerkleDepth]uint8
	curZ := prover.EmptyLeaf
	curH := cm
	for lvl := 0; lvl < prover.MerkleDepth; lvl++ {
		sibs[lvl] = curZ
		bits[lvl] = 0
		curH = prover.Poseidon2Hash2(curH, curZ)
		curZ = prover.Poseidon2Hash2(curZ, curZ)
	}
	root := curH
	rootB := prover.DigestToBytes32(root)

	// Verify on-chain currentRoot matches
	rcData, _ := pabi.Pack("currentRoot", big.NewInt(0))
	rcOut, err := c.CallContract(ctx, qrl.CallMsg{To: &poolAddr, Data: rcData}, nil)
	must(err)
	var onChainRoot [32]byte
	must(pabi.UnpackIntoInterface(&onChainRoot, "currentRoot", rcOut))
	if onChainRoot != rootB {
		fmt.Fprintf(os.Stderr, "root mismatch: on-chain %x != local %x\n", onChainRoot, rootB)
		os.Exit(7)
	}
	fmt.Printf("On-chain root verified: 0x%x\n", rootB)

	// 4. Generate STARK proof and execute private withdrawal of 1 QSC back to deployer
	recipient := w.GetAddress()
	pub := &prover.PublicInputs{
		ChainID:       cid.Uint64(),
		PoolAddress:   poolAddr,
		Pool:          0,
		Root:          root,
		NullifierHash: nh,
		Recipient:     recipient,
		Fee:           0,
	}
	wit := &prover.Witness{
		NullifierSecret: ns,
		Secret:          sec,
		Siblings:        sibs,
		PathBits:        bits,
	}
	t0 := time.Now()
	proof, err := prover.Prove(pub, wit)
	must(err)
	proofBytes := proof.MarshalBinary()
	fmt.Printf("Mainnet STARK proof generated in %v (%d bytes)\n", time.Since(t0), len(proofBytes))

	wData, err := pabi.Pack("withdraw", big.NewInt(0), rootB, nhB, recipient, big.NewInt(0), proofBytes)
	must(err)
	rW := sendTx(c, cid, w, &poolAddr, big.NewInt(0), wData, false, "withdraw-1qsc")

	// 5. Double-spend attempt (same nullifier) MUST revert
	rDS := sendTx(c, cid, w, &poolAddr, big.NewInt(0), wData, true, "double-spend-attempt")

	summary := map[string]any{
		"chainId":           cid.Uint64(),
		"verifierAddress":   verifierAddr.Hex(),
		"verifierDeployTx":  rv.TxHash.Hex(),
		"verifierDeployGas": rv.GasUsed,
		"poolV2Address":     poolAddr.Hex(),
		"poolV2DeployTx":    rp.TxHash.Hex(),
		"poolV2DeployGas":   rp.GasUsed,
		"depositTx":         rDep.TxHash.Hex(),
		"depositBlock":      rDep.BlockNumber.Uint64(),
		"depositGas":        rDep.GasUsed,
		"withdrawTx":        rW.TxHash.Hex(),
		"withdrawBlock":     rW.BlockNumber.Uint64(),
		"withdrawGas":       rW.GasUsed,
		"proofSizeBytes":    len(proofBytes),
		"doubleSpendTx":     rDS.TxHash.Hex(),
		"doubleSpendBlock":  rDS.BlockNumber.Uint64(),
		"doubleSpendStatus": rDS.Status,
	}
	sb, _ := json.MarshalIndent(summary, "", "  ")
	_ = os.WriteFile("mainnet-deployment.json", sb, 0644)
	fmt.Println("=== MAINNET DEPLOYMENT SUMMARY ===")
	fmt.Println(string(sb))
}
