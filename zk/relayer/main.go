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
	"net"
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

// Rate limits and HTTP server bounds (audit item #9).
//
// The valid-relay budget (global + per recipient) is only charged AFTER a request has
// passed every check, including the on-chain STARK verification dry-run, so junk or
// invalid proofs can never exhaust it and starve real private withdrawals.
// Junk is instead throttled per client IP in its own bucket.
const (
	validGlobalPerMin    = 12
	validPerRecipientMin = 4
	junkPerIPPerMin      = 30 // failed/invalid withdrawal attempts allowed per client IP per minute
	verifyPerIPPerMin    = 60 // withdrawal attempts per client IP per minute that may reach the node (root/nullifier/EstimateGas)
	maxTrackedIPs        = 50000

	maxWithdrawBody = 256 << 10
	maxRelayRawBody = 160 << 10
	maxRPCBody      = 256 << 10

	readHeaderTimeout = 5 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 60 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 16 << 10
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

	txMu   sync.Mutex
	rlMu   sync.Mutex
	global []time.Time
	perRec map[string][]time.Time

	// Per-client-IP junk / verification-attempt throttles, separate from the valid-relay budget.
	ipMu      sync.Mutex
	junkIP    map[string][]time.Time
	attemptIP map[string][]time.Time

	now func() time.Time

	// Chain hooks (default to the qrlclient calls in chain_*.go methods); overridable in tests.
	knownRootFn func(ctx context.Context, pool uint64, root [32]byte) (bool, error)
	nullSpentFn func(ctx context.Context, pool uint64, nh [32]byte) (bool, error)
	estimateFn  func(ctx context.Context, calldata []byte) (uint64, error)
	submitFn    func(ctx context.Context, calldata []byte, estGas uint64) (string, error)
}

type ctxKey int

const clientIPKey ctxKey = 1

// withClientIP tags a request context with the end-client IP when it is known.
func withClientIP(ctx context.Context, ip string) context.Context {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ctx
	}
	return context.WithValue(ctx, clientIPKey, ip)
}

func clientIPFrom(ctx context.Context) string {
	if v, ok := ctx.Value(clientIPKey).(string); ok {
		return v
	}
	return ""
}

// httpClientIP returns the client IP for a direct HTTP request. Forwarding headers are
// honoured only when the immediate peer is loopback (a local reverse proxy / bridge);
// a direct remote client cannot spoof its bucket.
func httpClientIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if cf := strings.TrimSpace(req.Header.Get("cf-connecting-ip")); cf != "" {
			return cf
		}
		if xff := req.Header.Get("x-forwarded-for"); xff != "" {
			parts := strings.Split(xff, ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				return last
			}
		}
		// Loopback peer with no forwarded client IP (e.g. the local RPC bridge, which serves
		// many users): unknown client, so no per-IP bucket is applied.
		return ""
	}
	return host
}

func (r *relayer) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func pruneWindow(ts []time.Time, cut time.Time) []time.Time {
	var out []time.Time
	for _, t := range ts {
		if t.After(cut) {
			out = append(out, t)
		}
	}
	return out
}

// ipThrottled reports whether this client IP has already used up its junk allowance or its
// verification-attempt allowance. It never records anything and never touches the valid budget.
func (r *relayer) ipThrottled(ip string) error {
	if ip == "" {
		return nil
	}
	r.ipMu.Lock()
	defer r.ipMu.Unlock()
	cut := r.clock().Add(-time.Minute)
	j := pruneWindow(r.junkIP[ip], cut)
	a := pruneWindow(r.attemptIP[ip], cut)
	if len(j) >= junkPerIPPerMin {
		return fmt.Errorf("too many invalid withdrawal requests from this client; try again shortly")
	}
	if len(a) >= verifyPerIPPerMin {
		return fmt.Errorf("too many withdrawal requests from this client; try again shortly")
	}
	return nil
}

func (r *relayer) noteIP(m map[string][]time.Time, ip string) {
	if ip == "" {
		return
	}
	now := r.clock()
	cut := now.Add(-time.Minute)
	if len(m) > maxTrackedIPs {
		for k, v := range m {
			if len(pruneWindow(v, cut)) == 0 {
				delete(m, k)
			}
		}
	}
	m[ip] = append(pruneWindow(m[ip], cut), now)
}

func (r *relayer) noteJunk(ip string) {
	r.ipMu.Lock()
	defer r.ipMu.Unlock()
	if r.junkIP == nil {
		r.junkIP = make(map[string][]time.Time)
	}
	r.noteIP(r.junkIP, ip)
}

func (r *relayer) noteAttempt(ip string) {
	r.ipMu.Lock()
	defer r.ipMu.Unlock()
	if r.attemptIP == nil {
		r.attemptIP = make(map[string][]time.Time)
	}
	r.noteIP(r.attemptIP, ip)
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

// checkRateLimit charges the valid-relay budget. Call it only for requests whose STARK proof
// has already been verified (see relayWithdraw).
func (r *relayer) checkRateLimit(recHex string) error {
	r.rlMu.Lock()
	defer r.rlMu.Unlock()
	now := r.clock()
	cut := now.Add(-1 * time.Minute)
	ng := pruneWindow(r.global, cut)
	if len(ng) >= validGlobalPerMin {
		r.global = ng
		return fmt.Errorf("relayer rate limit exceeded; try again shortly")
	}
	nr := pruneWindow(r.perRec[recHex], cut)
	if len(nr) >= validPerRecipientMin {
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
		"ok":          true,
		"chainId":     r.chainID.Uint64(),
		"blockNumber": bn,
		"poolV2":      r.poolAddr.Hex(),
		"verifier":    r.verAddr,
		"relayer":     common.Address(r.wallet.GetAddress()).Hex(),
		"balanceQsc":  balStr,
		"fee":         0,
		"rateLimit":   "12/min global, 4/min per recipient",
	}
}

// relayWithdraw validates, verifies and relays one private withdrawal.
//
// Order of checks (audit item #9): cheap schema/bounds checks, per-client-IP junk throttle,
// cheap on-chain view checks, full STARK verification dry-run (EstimateGas), and only THEN the
// global / per-recipient valid-relay budget is charged, immediately before the transaction is
// signed and sent. Invalid or junk requests therefore never consume the valid-relay budget.
func (r *relayer) relayWithdraw(ctx context.Context, pool uint64, root, nh [32]byte, rec common.Address, fee uint64, proof []byte) (string, uint64, error) {
	ip := clientIPFrom(ctx)
	if err := r.ipThrottled(ip); err != nil {
		return "", 0, err
	}
	if err := r.validateWithdraw(pool, root, nh, rec, fee, proof); err != nil {
		r.noteJunk(ip)
		return "", 0, err
	}
	r.noteAttempt(ip)

	// Cheap pre-flight view checks before running full STARK EstimateGas
	known, err := r.knownRoot(ctx, pool, root)
	if err != nil {
		return "", 0, fmt.Errorf("isKnownRoot call failed: %v", err)
	}
	if !known {
		r.noteJunk(ip)
		return "", 0, fmt.Errorf("unknown Merkle root for pool %d", pool)
	}

	spent, err := r.nullifierSpent(ctx, pool, nh)
	if err != nil {
		return "", 0, fmt.Errorf("nullifierSpent call failed: %v", err)
	}
	if spent {
		r.noteJunk(ip)
		return "", 0, fmt.Errorf("note already withdrawn (nullifier spent)")
	}

	calldata, err := r.pabi.Pack("withdraw", new(big.Int).SetUint64(pool), root, nh, rec, new(big.Int).SetUint64(fee), proof)
	if err != nil {
		return "", 0, fmt.Errorf("abi pack failed: %v", err)
	}

	// Full on-chain STARK verification dry-run via EstimateGas BEFORE spending any gas
	estGas, err := r.estimateWithdraw(ctx, calldata)
	if err != nil {
		r.noteJunk(ip)
		return "", 0, fmt.Errorf("proof rejected by verifier: %v", err)
	}

	// Proof verified: now charge the valid-relay budget (global 12/min, 4/min per recipient).
	if err := r.checkRateLimit(strings.ToLower(rec.Hex())); err != nil {
		return "", 0, err
	}

	txHash, err := r.submitWithdraw(ctx, calldata, estGas)
	if err != nil {
		return "", 0, err
	}
	return txHash, estGas, nil
}

func (r *relayer) validateWithdraw(pool uint64, root, nh [32]byte, rec common.Address, fee uint64, proof []byte) error {
	if pool > 3 {
		return fmt.Errorf("unknown pool %d", pool)
	}
	if fee != 0 {
		return fmt.Errorf("fee must be 0")
	}
	if rec == (common.Address{}) {
		return fmt.Errorf("recipient cannot be zero")
	}
	if !isCanonicalDigest(root) {
		return fmt.Errorf("non-canonical root")
	}
	if !isCanonicalDigest(nh) {
		return fmt.Errorf("non-canonical nullifierHash")
	}
	if len(proof) < 18352 || len(proof) > 65000 {
		return fmt.Errorf("invalid proof length: %d", len(proof))
	}
	return nil
}

func (r *relayer) knownRoot(ctx context.Context, pool uint64, root [32]byte) (bool, error) {
	if r.knownRootFn != nil {
		return r.knownRootFn(ctx, pool, root)
	}
	knownData, _ := r.pabi.Pack("isKnownRoot", new(big.Int).SetUint64(pool), root)
	knownOut, err := r.client.CallContract(ctx, qrl.CallMsg{To: &r.poolAddr, Data: knownData}, nil)
	if err != nil {
		return false, err
	}
	var known bool
	if err := r.pabi.UnpackIntoInterface(&known, "isKnownRoot", knownOut); err != nil {
		return false, nil
	}
	return known, nil
}

func (r *relayer) nullifierSpent(ctx context.Context, pool uint64, nh [32]byte) (bool, error) {
	if r.nullSpentFn != nil {
		return r.nullSpentFn(ctx, pool, nh)
	}
	spentData, _ := r.pabi.Pack("nullifierSpent", new(big.Int).SetUint64(pool), nh)
	spentOut, err := r.client.CallContract(ctx, qrl.CallMsg{To: &r.poolAddr, Data: spentData}, nil)
	if err != nil {
		return false, err
	}
	var spent bool
	if err := r.pabi.UnpackIntoInterface(&spent, "nullifierSpent", spentOut); err != nil {
		return true, nil
	}
	return spent, nil
}

func (r *relayer) estimateWithdraw(ctx context.Context, calldata []byte) (uint64, error) {
	if r.estimateFn != nil {
		return r.estimateFn(ctx, calldata)
	}
	return r.client.EstimateGas(ctx, qrl.CallMsg{
		From: r.wallet.GetAddress(),
		To:   &r.poolAddr,
		Data: calldata,
	})
}

func (r *relayer) submitWithdraw(ctx context.Context, calldata []byte, estGas uint64) (string, error) {
	if r.submitFn != nil {
		return r.submitFn(ctx, calldata, estGas)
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
		return "", fmt.Errorf("nonce fetch failed: %v", err)
	}
	tip, err := r.client.SuggestGasTipCap(ctx)
	if err != nil {
		tip = big.NewInt(1_000_000_000)
	}
	head, err := r.client.HeaderByNumber(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("header fetch failed: %v", err)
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
		return "", fmt.Errorf("sign failed: %v", err)
	}
	if err := r.client.SendTransaction(ctx, tx); err != nil {
		return "", fmt.Errorf("send tx failed: %v", err)
	}
	log.Printf("relayed withdraw gasEst=%d tx=%s", estGas, tx.Hash().Hex())
	return tx.Hash().Hex(), nil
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

// relayRaw counts malformed raw payloads from a known client IP as junk.
func (r *relayer) relayRaw(ctx context.Context, raw []byte) (string, uint64, error) {
	txHash, estGas, err := r.decodeAndRelayRaw(ctx, raw)
	if err != nil && (err.Error() == "relay payload too short" || err.Error() == "bad relay magic") {
		r.noteJunk(clientIPFrom(ctx))
	}
	return txHash, estGas, err
}

func (r *relayer) handleWithdrawJSON(ctx context.Context, body []byte) (int, map[string]any) {
	ip := clientIPFrom(ctx)
	bad := func(msg string) (int, map[string]any) {
		r.noteJunk(ip)
		return 400, map[string]any{"ok": false, "error": msg}
	}
	if err := r.ipThrottled(ip); err != nil {
		return 429, map[string]any{"ok": false, "error": err.Error()}
	}
	var req withdrawReq
	if err := json.Unmarshal(body, &req); err != nil {
		return bad("invalid JSON")
	}
	root, err := parseBytes32(req.Root)
	if err != nil {
		return bad("root: " + err.Error())
	}
	nh, err := parseBytes32(req.NullifierHash)
	if err != nil {
		return bad("nullifierHash: " + err.Error())
	}
	rec, err := parseAddr(req.Recipient)
	if err != nil {
		return bad("recipient: " + err.Error())
	}
	pHex := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(req.Proof), "0x"), "0X")
	proof, err := hex.DecodeString(pHex)
	if err != nil {
		return bad("proof: invalid hex")
	}
	txHash, estGas, err := r.relayWithdraw(ctx, req.Pool, root, nh, rec, req.Fee, proof)
	if err != nil {
		st := 400
		if strings.Contains(err.Error(), "from this client") {
			st = 429
		}
		return st, map[string]any{"ok": false, "error": err.Error()}
	}
	relayerAddr := ""
	if r.wallet != nil {
		relayerAddr = common.Address(r.wallet.GetAddress()).Hex()
	}
	return 200, map[string]any{"ok": true, "txHash": txHash, "relayer": relayerAddr, "gasEstimate": estGas}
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
				IP   string          `json:"ip,omitempty"` // optional end-client IP forwarded by the edge Worker
			}
			if json.Unmarshal(data, &m) != nil || m.ID == "" {
				continue
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				ctx = withClientIP(ctx, m.IP)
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
		rpcURL:    rpcURL,
		poolAddr:  poolAddr,
		verAddr:   verHex,
		chainID:   big.NewInt(defaultChainID),
		pabi:      pabi,
		wallet:    k.Wallet,
		client:    client,
		hc:        &http.Client{Timeout: 20 * time.Second},
		perRec:    make(map[string][]time.Time),
		junkIP:    make(map[string][]time.Time),
		attemptIP: make(map[string][]time.Time),
	}
	log.Printf("qsc-zk-relayer started: relayer=%s poolV2=%s rpc=%s", common.Address(rel.wallet.GetAddress()).Hex(), rel.poolAddr.Hex(), rpcURL)

	if wsURL := os.Getenv("QSC_RELAYER_WS_URL"); wsURL != "" {
		go rel.runWSLoop(wsURL, os.Getenv("QSC_RELAYER_TOKEN_FILE"))
	}

	mux := rel.routes()
	listen := os.Getenv("QSC_RELAYER_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:17650"
	}
	log.Printf("listening on %s", listen)
	log.Fatal(newHTTPServer(listen, mux).ListenAndServe())
}

// readBodyLimited reads at most max bytes and answers 413 if the body is larger.
func readBodyLimited(w http.ResponseWriter, req *http.Request, max int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, max))
	if err != nil {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": fmt.Sprintf("request too large (max %d KiB) or unreadable", max>>10)})
		return nil, false
	}
	return body, true
}

// newHTTPServer builds the relayer HTTP server with timeouts so slow or idle clients
// (slowloris-style) cannot hold connections open indefinitely.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

// routes builds the local HTTP mux (also used by tests).
func (rel *relayer) routes() *http.ServeMux {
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
		body, ok := readBodyLimited(w, req, maxWithdrawBody)
		if !ok {
			return
		}
		st, out := rel.handleWithdrawJSON(withClientIP(req.Context(), httpClientIP(req)), body)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(st)
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/relay-raw", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		body, ok := readBodyLimited(w, req, maxRelayRawBody)
		if !ok {
			return
		}
		var hexPayload string
		if bytes.HasPrefix(body, []byte("0x")) {
			hexPayload = string(bytes.TrimSpace(body))
		} else {
			hexPayload = hexutil.Encode(body)
		}
		ctx := withClientIP(req.Context(), httpClientIP(req))
		raw, err := hexutil.Decode(hexPayload)
		if err != nil {
			rel.noteJunk(clientIPFrom(ctx))
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "invalid hex payload"})
			return
		}
		txHash, estGas, err := rel.relayRaw(ctx, raw)
		w.Header().Set("content-type", "application/json")
		if err != nil {
			if strings.Contains(err.Error(), "from this client") {
				w.WriteHeader(429)
			} else {
				w.WriteHeader(400)
			}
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
		body, ok := readBodyLimited(w, req, maxRPCBody)
		if !ok {
			return
		}
		st, out := rel.proxyRPC(req.Context(), body)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(st)
		w.Write(out)
	})

	return mux
}
