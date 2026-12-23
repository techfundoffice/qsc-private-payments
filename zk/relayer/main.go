// QSC Note Pool v2 Zero-Knowledge Relayer (chain 7217).
// Verifies STARK withdrawal proofs off-chain via local gqrl EstimateGas before paying gas.
// Exposes local HTTP on 127.0.0.1:17650 (for qsc-rpc-bridge) and optional outbound WebSocket
// to the public qsc-zk-relayer Cloudflare Worker.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	qrl "github.com/theQRL/go-qrl"
	"github.com/theQRL/go-qrl/accounts/abi"
	"github.com/theQRL/go-qrl/accounts/keystore"
	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/common/hexutil"
	"github.com/theQRL/go-qrl/core/types"
	"github.com/theQRL/go-qrl/crypto/pqcrypto/wallet"
	"github.com/theQRL/go-qrl/qrlclient"
)

const (
	defaultRPCURL   = "http://127.0.0.1:17545"
	defaultPoolV2   = "Q49bc362E00302D8834631B138cD9941Ac419e888D8388A62f5384F88B5C349B2862D428E2c9b584adA3d784bCd560f16905006421361d1724891Ac39DD47E7BC"
	defaultVerifier = "QDC5dE9A059dC41771ac4d16712De9c25C75121B3fdBE124045C0137248D356df2089CB0ba6E9c02928903D6E9da3461811DA38565022125De9B87d87D0c9dF51"
	defaultChainID  = 7217
	magicPrefix     = "QSCRELAY"
	goldilocksP     = uint64(0xffffffff00000001)
)

const poolV2ABIJSON = `[
  {"name":"withdraw","type":"function","stateMutability":"nonpayable","inputs":[
    {"name":"pool","type":"uint256"},
    {"name":"root","type":"bytes32"},
    {"name":"nullifierHash","type":"bytes32"},
    {"name":"recipient","type":"address"},
    {"name":"fee","type":"uint256"},
    {"name":"proof","type":"bytes"}
  ],"outputs":[]},
  {"name":"isKnownRoot","type":"function","stateMutability":"view","inputs":[
    {"name":"pool","type":"uint256"},
    {"name":"root","type":"bytes32"}
  ],"outputs":[{"name":"","type":"bool"}]},
  {"name":"nullifierSpent","type":"function","stateMutability":"view","inputs":[
    {"name":"pool","type":"uint256"},
    {"name":"nullifierHash","type":"bytes32"}
  ],"outputs":[{"name":"","type":"bool"}]}
]`

var allowedRPCMethods = map[string]bool{
	"qrl_blockNumber": true, "qrl_chainId": true, "net_version": true, "web3_clientVersion": true,
	"qrl_getBlockByNumber": true, "qrl_getBlockByHash": true, "qrl_getTransactionByHash": true, "qrl_getTransactionReceipt": true,
	"qrl_getBalance": true, "qrl_getTransactionCount": true, "qrl_getCode": true, "qrl_getStorageAt": true, "qrl_call": true,
	"qrl_estimateGas": true, "qrl_gasPrice": true, "qrl_maxPriorityFeePerGas": true, "qrl_feeHistory": true, "qrl_syncing": true,
	"qrl_getLogs": true, "qrl_getBlockReceipts": true, "qrl_sendRawTransaction": true,
}

type withdrawReq struct {
	Pool          uint64 `json:"pool"`
	Root          string `json:"root"`
	NullifierHash string `json:"nullifierHash"`
	Recipient     string `json:"recipient"`
	Fee           uint64 `json:"fee"`
	Proof         string `json:"proof"`
}

type relayer struct {
	rpcURL   string
	poolAddr common.Address
	verAddr  string
	chainID  *big.Int
	pabi     abi.ABI
	wallet   wallet.Wallet
	client   *qrlclient.Client
	hc       *http.Client

	txMu    sync.Mutex
	rlMu    sync.Mutex
	global  []time.Time
	perRec  map[string][]time.Time
}

func isCanonicalDigest(b [32]byte) bool {
	for i := 0; i < 4; i++ {
		if binary.BigEndian.Uint64(b[i*8:(i+1)*8]) >= goldilocksP {
			return false
		}
	}
	return true
}

func parseBytes32(s string) ([32]byte, error) {
	var out [32]byte
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("expected 32-byte hex")
	}
	copy(out[:], b)
	return out, nil
}

func parseAddr(s string) (common.Address, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "q") {
		s = "Q" + s[1:]
	}
	if !common.IsAddress(s) {
		return common.Address{}, fmt.Errorf("invalid QSC address")
	}
	return common.NewAddressFromString(s)
}

func (r *relayer) checkRateLimit(recHex string) error {
	r.rlMu.Lock()
	defer r.rlMu.Unlock()
	now := time.Now()
	cut := now.Add(-1 * time.Minute)
	var ng []time.Time
	for _, t := range r.global {
		if t.After(cut) {
			ng = append(ng, t)
		}
	}
	if len(ng) >= 12 {
		r.global = ng
		return fmt.Errorf("relayer rate limit exceeded; try again shortly")
	}
	var nr []time.Time
	for _, t := range r.perRec[recHex] {
		if t.After(cut) {
			nr = append(nr, t)
		}
	}
	if len(nr) >= 4 {
		r.perRec[recHex] = nr
		return fmt.Errorf("recipient rate limit exceeded; try again shortly")
	}
	r.global = append(ng, now)
	r.perRec[recHex] = append(nr, now)
	return nil
}

func (r *relayer) status(ctx context.Context) map[string]any {
	bal, err := r.client.BalanceAt(ctx, r.wallet.GetAddress(), nil)
	balStr := "0"
	if err == nil && bal != nil {
		f := new(big.Float).Quo(new(big.Float).SetInt(bal), big.NewFloat(1e18))
		balStr = f.Text('f', 4)
	}
	bn, _ := r.client.BlockNumber(ctx)
	return map[string]any{
		"ok":         true,
		"chainId":    r.chainID.Uint64(),
		"blockNumber": bn,
		"poolV2":     r.poolAddr.Hex(),
		"verifier":   r.verAddr,
		"relayer":    common.Address(r.wallet.GetAddress()).Hex(),
		"balanceQsc": balStr,
		"fee":        0,
		"rateLimit":  "12/min global, 4/min per recipient",
	}
}

func (r *relayer) relayWithdraw(ctx context.Context, pool uint64, root, nh [32]byte, rec common.Address, fee uint64, proof []byte) (string, uint64, error) {
	if pool > 3 {
		return "", 0, fmt.Errorf("unknown pool %d", pool)
	}
	if fee != 0 {
		return "", 0, fmt.Errorf("fee must be 0")
	}
	if rec == (common.Address{}) {
		return "", 0, fmt.Errorf("recipient cannot be zero")
	}
	if !isCanonicalDigest(root) {
		return "", 0, fmt.Errorf("non-canonical root")
	}
	if !isCanonicalDigest(nh) {
		return "", 0, fmt.Errorf("non-canonical nullifierHash")
	}
	if len(proof) < 18352 || len(proof) > 65000 {
		return "", 0, fmt.Errorf("invalid proof length: %d", len(proof))
	}
	if err := r.checkRateLimit(strings.ToLower(rec.Hex())); err != nil {
		return "", 0, err
	}

	// Cheap pre-flight view checks before running full STARK EstimateGas
	knownData, _ := r.pabi.Pack("isKnownRoot", new(big.Int).SetUint64(pool), root)
	knownOut, err := r.client.CallContract(ctx, qrl.CallMsg{To: &r.poolAddr, Data: knownData}, nil)
	if err != nil {
		return "", 0, fmt.Errorf("isKnownRoot call failed: %v", err)
	}
	var known bool
	if err := r.pabi.UnpackIntoInterface(&known, "isKnownRoot", knownOut); err != nil || !known {
		return "", 0, fmt.Errorf("unknown Merkle root for pool %d", pool)
	}

	spentData, _ := r.pabi.Pack("nullifierSpent", new(big.Int).SetUint64(pool), nh)
	spentOut, err := r.client.CallContract(ctx, qrl.CallMsg{To: &r.poolAddr, Data: spentData}, nil)
	if err != nil {
		return "", 0, fmt.Errorf("nullifierSpent call failed: %v", err)
	}
	var spent bool
	if err := r.pabi.UnpackIntoInterface(&spent, "nullifierSpent", spentOut); err != nil || spent {
		return "", 0, fmt.Errorf("note already withdrawn (nullifier spent)")
	}

	calldata, err := r.pabi.Pack("withdraw", new(big.Int).SetUint64(pool), root, nh, rec, new(big.Int).SetUint64(fee), proof)
	if err != nil {
		return "", 0, fmt.Errorf("abi pack failed: %v", err)
	}

	// Full on-chain STARK verification dry-run via EstimateGas BEFORE spending any gas
	estGas, err := r.client.EstimateGas(ctx, qrl.CallMsg{
		From: r.wallet.GetAddress(),
		To:   &r.poolAddr,
		Data: calldata,
	})
	if err != nil {
		return "", 0, fmt.Errorf("proof rejected by verifier: %v", err)
	}
	gasLimit := estGas*12/10 + 100_000
	if gasLimit > 19_500_000 {
		gasLimit = 19_500_000
	}

	// Serialize nonce & submit transaction from relayer wallet
	r.txMu.Lock()
	defer r.txMu.Unlock()

	nonce, err := r.client.PendingNonceAt(ctx, r.wallet.GetAddress())
	if err != nil {
		return "", 0, fmt.Errorf("nonce fetch failed: %v", err)
	}
	tip, err := r.client.SuggestGasTipCap(ctx)
	if err != nil {
		tip = big.NewInt(1_000_000_000)
	}
	head, err := r.client.HeaderByNumber(ctx, nil)
	if err != nil {
		return "", 0, fmt.Errorf("header fetch failed: %v", err)
	}
	feeCap := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
	if feeCap.Sign() <= 0 {
		feeCap = big.NewInt(2_000_000_000)
	}

	tx, err := types.SignNewTx(r.wallet, types.NewZondSigner(r.chainID), &types.DynamicFeeTx{
		ChainID:   r.chainID,
		Nonce:     nonce,
		GasTipCap: tip,
		GasFeeCap: feeCap,
		Gas:       gasLimit,
		To:        &r.poolAddr,
		Value:     big.NewInt(0),
		Data:      calldata,
	})
	if err != nil {
		return "", 0, fmt.Errorf("sign failed: %v", err)
	}
	if err := r.client.SendTransaction(ctx, tx); err != nil {
		return "", 0, fmt.Errorf("send tx failed: %v", err)
	}
	log.Printf("relayed withdraw pool=%d rec=%s..%s gasEst=%d tx=%s", pool, rec.Hex()[:10], rec.Hex()[len(rec.Hex())-6:], estGas, tx.Hash().Hex())
	return tx.Hash().Hex(), estGas, nil
}

func (r *relayer) decodeAndRelayRaw(ctx context.Context, raw []byte) (string, uint64, error) {
	// Format: [8B "QSCRELAY"][1B pool][32B root][32B nullifierHash][64B recipient][8B fee BE][proof bytes]
	const hdrLen = 8 + 1 + 32 + 32 + 64 + 8 // 145 bytes
	if len(raw) < hdrLen+18352 {
		return "", 0, fmt.Errorf("relay payload too short")
	}
	if string(raw[:8]) != magicPrefix {
		return "", 0, fmt.Errorf("bad relay magic")
	}
	pool := uint64(raw[8])
	var root, nh [32]byte
	copy(root[:], raw[9:41])
	copy(nh[:], raw[41:73])
	var rec common.Address
	copy(rec[:], raw[73:137])
	fee := binary.BigEndian.Uint64(raw[137:145])
	proof := raw[145:]
	return r.relayWithdraw(ctx, pool, root, nh, rec, fee, proof)
}

func (r *relayer) handleWithdrawJSON(ctx context.Context, body []byte) (int, map[string]any) {
	var req withdrawReq
	if err := json.Unmarshal(body, &req); err != nil {
		return 400, map[string]any{"ok": false, "error": "invalid JSON"}
	}
	root, err := parseBytes32(req.Root)
	if err != nil {
		return 400, map[string]any{"ok": false, "error": "root: " + err.Error()}
	}
	nh, err := parseBytes32(req.NullifierHash)
	if err != nil {
		return 400, map[string]any{"ok": false, "error": "nullifierHash: " + err.Error()}
	}
	rec, err := parseAddr(req.Recipient)
	if err != nil {
		return 400, map[string]any{"ok": false, "error": "recipient: " + err.Error()}
	}
	pHex := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(req.Proof), "0x"), "0X")
	proof, err := hex.DecodeString(pHex)
	if err != nil {
		return 400, map[string]any{"ok": false, "error": "proof: invalid hex"}
	}
	txHash, estGas, err := r.relayWithdraw(ctx, req.Pool, root, nh, rec, req.Fee, proof)
	if err != nil {
		return 400, map[string]any{"ok": false, "error": err.Error()}
	}
	return 200, map[string]any{"ok": true, "txHash": txHash, "relayer": common.Address(r.wallet.GetAddress()).Hex(), "gasEstimate": estGas}
}

func (r *relayer) proxyRPC(ctx context.Context, body []byte) (int, []byte) {
	var single struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &single); err != nil || single.Method == "" {
		return 400, []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"single JSON-RPC object required"}}`)
	}
	m := single.Method
	if strings.HasPrefix(m, "eth_") && m != "eth_sendRawTransaction" {
		m = "qrl_" + m[4:]
	}
	if !allowedRPCMethods[m] {
		return 403, []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":"method not allowed"}}`)
	}
	if m != single.Method {
		var obj map[string]any
		if json.Unmarshal(body, &obj) == nil {
			obj["method"] = m
			body, _ = json.Marshal(obj)
		}
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", r.rpcURL, bytes.NewReader(body))
	req.Header.Set("content-type", "application/json")
	resp, err := r.hc.Do(req)
	if err != nil {
		return 502, []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"upstream RPC unavailable"}}`)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, out
}

func (r *relayer) runWSLoop(wsURL, tokenFile string) {
	for {
		tokBytes, err := os.ReadFile(tokenFile)
		if err != nil {
			log.Println("ws token read error:", err)
			time.Sleep(10 * time.Second)
			continue
		}
		h := http.Header{"Authorization": {"Bearer " + strings.TrimSpace(string(tokBytes))}, "User-Agent": {"qsc-zk-relayer/1"}}
		c, _, err := websocket.DefaultDialer.Dial(wsURL, h)
		if err != nil {
			log.Println("ws dial failed:", err)
			time.Sleep(5 * time.Second)
			continue
		}
		log.Println("relayer ws connected to", wsURL)
		var wmu sync.Mutex
		done := make(chan struct{})
		go func() {
			tk := time.NewTicker(25 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-done:
					return
				case <-tk.C:
					wmu.Lock()
					c.SetWriteDeadline(time.Now().Add(10 * time.Second))
					err := c.WriteMessage(websocket.TextMessage, []byte("ping"))
					wmu.Unlock()
					if err != nil {
						c.Close()
						return
					}
				}
			}
		}()
		for {
			c.SetReadDeadline(time.Now().Add(90 * time.Second))
			_, data, err := c.ReadMessage()
			if err != nil {
				log.Println("ws read:", err)
				break
			}
			if string(data) == "pong" {
				continue
			}
			var m struct {
				ID   string          `json:"id"`
				Op   string          `json:"op"`
				Body json.RawMessage `json:"body"`
			}
			if json.Unmarshal(data, &m) != nil || m.ID == "" {
				continue
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				var status int
				var respBody any
				switch m.Op {
				case "status":
					status = 200
					respBody = r.status(ctx)
				case "withdraw":
					status, respBody = r.handleWithdrawJSON(ctx, m.Body)
				case "rpc":
					var out []byte
					status, out = r.proxyRPC(ctx, m.Body)
					respBody = json.RawMessage(out)
				default:
					status = 404
					respBody = map[string]any{"ok": false, "error": "unknown op"}
				}
				out, _ := json.Marshal(map[string]any{"id": m.ID, "status": status, "body": respBody})
				wmu.Lock()
				c.SetWriteDeadline(time.Now().Add(10 * time.Second))
				c.WriteMessage(websocket.TextMessage, out)
				wmu.Unlock()
			}()
		}
		close(done)
		c.Close()
		time.Sleep(3 * time.Second)
	}
}

func main() {
	rpcURL := os.Getenv("QSC_RPC_URL")
	if rpcURL == "" {
		rpcURL = defaultRPCURL
	}
	poolHex := os.Getenv("QSC_POOL_V2")
	if poolHex == "" {
		poolHex = defaultPoolV2
	}
	verHex := os.Getenv("QSC_VERIFIER")
	if verHex == "" {
		verHex = defaultVerifier
	}
	keyfile := os.Getenv("QSC_RELAYER_KEYFILE")
	passfile := os.Getenv("QSC_RELAYER_PASSFILE")
	if keyfile == "" || passfile == "" {
		log.Fatal("QSC_RELAYER_KEYFILE and QSC_RELAYER_PASSFILE required")
	}
	kj, err := os.ReadFile(keyfile)
	if err != nil {
		log.Fatal("read keyfile:", err)
	}
	pw, err := os.ReadFile(passfile)
	if err != nil {
		log.Fatal("read passfile:", err)
	}
	k, err := keystore.DecryptKey(kj, strings.TrimSpace(string(pw)))
	if err != nil {
		log.Fatal("decrypt keyfile:", err)
	}
	pabi, err := abi.JSON(strings.NewReader(poolV2ABIJSON))
	if err != nil {
		log.Fatal(err)
	}
	poolAddr, err := parseAddr(poolHex)
	if err != nil {
		log.Fatal(err)
	}
	client, err := qrlclient.Dial(rpcURL)
	if err != nil {
		log.Fatal("dial rpc:", err)
	}
	rel := &relayer{
		rpcURL:   rpcURL,
		poolAddr: poolAddr,
		verAddr:  verHex,
		chainID:  big.NewInt(defaultChainID),
		pabi:     pabi,
		wallet:   k.Wallet,
		client:   client,
		hc:       &http.Client{Timeout: 20 * time.Second},
		perRec:   make(map[string][]time.Time),
	}
	log.Printf("qsc-zk-relayer started: relayer=%s poolV2=%s rpc=%s", common.Address(rel.wallet.GetAddress()).Hex(), rel.poolAddr.Hex(), rpcURL)

	if wsURL := os.Getenv("QSC_RELAYER_WS_URL"); wsURL != "" {
		go rel.runWSLoop(wsURL, os.Getenv("QSC_RELAYER_TOKEN_FILE"))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("content-type", "application/json")
		json.NewEncoder(w).Encode(rel.status(req.Context()))
	})
	mux.HandleFunc("/withdraw", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, 256<<10))
		st, out := rel.handleWithdrawJSON(req.Context(), body)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(st)
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/relay-raw", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, 160<<10))
		var hexPayload string
		if bytes.HasPrefix(body, []byte("0x")) {
			hexPayload = string(bytes.TrimSpace(body))
		} else {
			hexPayload = hexutil.Encode(body)
		}
		raw, err := hexutil.Decode(hexPayload)
		if err != nil {
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "invalid hex payload"})
			return
		}
		txHash, estGas, err := rel.decodeAndRelayRaw(req.Context(), raw)
		w.Header().Set("content-type", "application/json")
		if err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "txHash": txHash, "gasEstimate": estGas})
	})
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, 256<<10))
		st, out := rel.proxyRPC(req.Context(), body)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(st)
		w.Write(out)
	})

	listen := os.Getenv("QSC_RELAYER_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:17650"
	}
	log.Printf("listening on %s", listen)
	log.Fatal(http.ListenAndServe(listen, mux))
}
