package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theQRL/go-qrl/accounts/abi"
	"github.com/theQRL/go-qrl/common"
)

// fakeChain simulates the pool contract: proofs whose first byte is 0xAA are valid,
// anything else is rejected by the STARK verifier dry-run (EstimateGas).
type fakeChain struct {
	mu       sync.Mutex
	estimate int
	submit   int
}

func newTestRelayer(t *testing.T) (*relayer, *fakeChain) {
	t.Helper()
	pabi, err := abi.JSON(strings.NewReader(poolV2ABIJSON))
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeChain{}
	r := &relayer{
		pabi:      pabi,
		chainID:   nil,
		perRec:    make(map[string][]time.Time),
		junkIP:    make(map[string][]time.Time),
		attemptIP: make(map[string][]time.Time),
		knownRootFn: func(ctx context.Context, pool uint64, root [32]byte) (bool, error) {
			return root[31] != 0xEE, nil // root ending 0xEE = unknown root
		},
		nullSpentFn: func(ctx context.Context, pool uint64, nh [32]byte) (bool, error) {
			return nh[31] == 0xDD, nil // nullifier ending 0xDD = already spent
		},
		estimateFn: func(ctx context.Context, calldata []byte) (uint64, error) {
			fc.mu.Lock()
			fc.estimate++
			fc.mu.Unlock()
			if proof, err := pabi.Methods["withdraw"].Inputs.Unpack(calldata[4:]); err == nil && len(proof[5].([]byte)) > 0 && proof[5].([]byte)[0] == 0xAA {
				return 12_700_000, nil
			}
			return 0, errors.New("execution reverted: invalid proof")
		},
		submitFn: func(ctx context.Context, calldata []byte, estGas uint64) (string, error) {
			fc.mu.Lock()
			fc.submit++
			n := fc.submit
			fc.mu.Unlock()
			return fmt.Sprintf("0x%064x", n), nil
		},
	}
	return r, fc
}

func digest(last byte) [32]byte {
	var d [32]byte
	d[31] = last
	if last == 0 {
		d[31] = 1
	}
	return d
}

func proofWith(first byte) []byte {
	p := make([]byte, 20000)
	p[0] = first
	return p
}

func recipient(i int) common.Address {
	var a common.Address
	a[0] = 0x51
	a[len(a)-2] = byte(i >> 8)
	a[len(a)-1] = byte(i)
	if i == 0 {
		a[len(a)-1] = 0x77
	}
	return a
}

func (r *relayer) validCount() int {
	r.rlMu.Lock()
	defer r.rlMu.Unlock()
	return len(pruneWindow(r.global, r.clock().Add(-time.Minute)))
}

func withdrawJSON(pool int, root, nh [32]byte, rec common.Address, proof []byte) []byte {
	b, _ := json.Marshal(map[string]any{
		"pool": pool, "root": hex.EncodeToString(root[:]), "nullifierHash": hex.EncodeToString(nh[:]),
		"recipient": rec.Hex(), "fee": 0, "proof": hex.EncodeToString(proof),
	})
	return b
}

func post(t *testing.T, h http.Handler, path, ip string, body []byte) (int, string) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(string(body)))
	req.RemoteAddr = ip + ":40000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// (a) invalid / junk proofs are rejected without consuming the valid-relay quota.
func TestJunkProofsDoNotConsumeValidRelayQuota(t *testing.T) {
	r, fc := newTestRelayer(t)
	h := r.routes()
	junkKinds := []struct {
		name string
		body []byte
	}{
		{"invalid json", []byte("not json")},
		{"bad root", []byte(`{"pool":0,"root":"zz"}`)},
		{"short proof", withdrawJSON(0, digest(1), digest(2), recipient(1), []byte{1, 2, 3})},
		{"unknown pool", withdrawJSON(9, digest(1), digest(2), recipient(1), proofWith(0xAA))},
		{"unknown root", withdrawJSON(0, digest(0xEE), digest(2), recipient(1), proofWith(0xAA))},
		{"spent nullifier", withdrawJSON(0, digest(1), digest(0xDD), recipient(1), proofWith(0xAA))},
		{"bad stark proof", withdrawJSON(0, digest(1), digest(2), recipient(1), proofWith(0xBB))},
	}
	for i := 0; i < 40; i++ {
		k := junkKinds[i%len(junkKinds)]
		code, body := post(t, h, "/withdraw", fmt.Sprintf("203.0.113.%d", 10+i%5), k.body)
		if code == 200 {
			t.Fatalf("%s: junk accepted: %s", k.name, body)
		}
	}
	// raw relay path junk too
	for i := 0; i < 5; i++ {
		post(t, h, "/relay-raw", "203.0.113.50", []byte("0x00"))
	}
	if got := r.validCount(); got != 0 {
		t.Fatalf("junk consumed valid-relay quota: global count = %d", got)
	}
	if fc.submit != 0 {
		t.Fatalf("junk caused %d submissions", fc.submit)
	}

	// A valid proof from a different client still succeeds normally.
	code, body := post(t, h, "/withdraw", "198.51.100.7", withdrawJSON(0, digest(1), digest(2), recipient(2), proofWith(0xAA)))
	if code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("valid withdrawal after junk flood failed: %d %s", code, body)
	}
	if got := r.validCount(); got != 1 {
		t.Fatalf("valid withdrawal should charge quota once, got %d", got)
	}
}

// One abusive IP is throttled in its own junk bucket; other clients are unaffected.
func TestPerIPJunkThrottleIsIsolated(t *testing.T) {
	r, fc := newTestRelayer(t)
	h := r.routes()
	throttled := false
	for i := 0; i < junkPerIPPerMin+10; i++ {
		code, _ := post(t, h, "/withdraw", "203.0.113.99", withdrawJSON(0, digest(1), digest(2), recipient(1), proofWith(0xBB)))
		if code == 429 {
			throttled = true
		}
	}
	if !throttled {
		t.Fatal("abusive IP was never throttled")
	}
	if fc.estimate > junkPerIPPerMin {
		t.Fatalf("abusive IP reached verifier %d times, want <= %d", fc.estimate, junkPerIPPerMin)
	}
	if got := r.validCount(); got != 0 {
		t.Fatalf("junk consumed valid quota: %d", got)
	}
	code, body := post(t, h, "/withdraw", "198.51.100.8", withdrawJSON(0, digest(1), digest(2), recipient(3), proofWith(0xAA)))
	if code != 200 {
		t.Fatalf("other client blocked by abusive IP: %d %s", code, body)
	}
	// The abusive IP can still be served? No: it stays throttled within the window, but its own valid request
	// is only delayed, never charged to the global budget.
	code, _ = post(t, h, "/withdraw", "203.0.113.99", withdrawJSON(0, digest(1), digest(2), recipient(4), proofWith(0xAA)))
	if code != 429 {
		t.Fatalf("expected abusive IP to remain throttled, got %d", code)
	}
}

// Requests relayed by the local RPC bridge (loopback, no client IP) share no junk bucket,
// so bridge junk cannot block bridge users; junk still never touches the valid budget.
func TestLoopbackBridgeJunkDoesNotBlockOthers(t *testing.T) {
	r, _ := newTestRelayer(t)
	h := r.routes()
	for i := 0; i < 3*junkPerIPPerMin; i++ {
		code, _ := post(t, h, "/relay-raw", "127.0.0.1", []byte("0x51534352454c4159"))
		if code == 429 {
			t.Fatal("loopback bridge request throttled by shared junk bucket")
		}
	}
	if got := r.validCount(); got != 0 {
		t.Fatalf("junk consumed valid quota: %d", got)
	}
	raw := rawPayload(0, digest(1), digest(2), recipient(5), proofWith(0xAA))
	code, body := post(t, h, "/relay-raw", "127.0.0.1", []byte("0x"+hex.EncodeToString(raw)))
	if code != 200 {
		t.Fatalf("valid raw relay failed: %d %s", code, body)
	}
}

func rawPayload(pool byte, root, nh [32]byte, rec common.Address, proof []byte) []byte {
	out := append([]byte(magicPrefix), pool)
	out = append(out, root[:]...)
	out = append(out, nh[:]...)
	out = append(out, rec[:]...)
	out = append(out, make([]byte, 8)...)
	return append(out, proof...)
}

// (b) valid proofs succeed normally, and the valid budget still applies to verified requests.
func TestValidProofsSucceedAndBudgetAppliesAfterVerification(t *testing.T) {
	r, fc := newTestRelayer(t)
	ctx := context.Background()
	for i := 0; i < validGlobalPerMin; i++ {
		tx, gas, err := r.relayWithdraw(ctx, 0, digest(1), digest(2), recipient(100+i), 0, proofWith(0xAA))
		if err != nil || tx == "" || gas == 0 {
			t.Fatalf("valid #%d failed: %v", i, err)
		}
	}
	if fc.submit != validGlobalPerMin {
		t.Fatalf("submitted %d, want %d", fc.submit, validGlobalPerMin)
	}
	_, _, err := r.relayWithdraw(ctx, 0, digest(1), digest(2), recipient(200), 0, proofWith(0xAA))
	if err == nil || !strings.Contains(err.Error(), "relayer rate limit exceeded") {
		t.Fatalf("expected global budget to apply to verified request, got %v", err)
	}
	// per-recipient budget
	r2, _ := newTestRelayer(t)
	for i := 0; i < validPerRecipientMin; i++ {
		if _, _, err := r2.relayWithdraw(ctx, 0, digest(1), digest(2), recipient(300), 0, proofWith(0xAA)); err != nil {
			t.Fatalf("recipient #%d: %v", i, err)
		}
	}
	if _, _, err := r2.relayWithdraw(ctx, 0, digest(1), digest(2), recipient(300), 0, proofWith(0xAA)); err == nil || !strings.Contains(err.Error(), "recipient rate limit") {
		t.Fatalf("expected per-recipient limit, got %v", err)
	}
	// budget window expires
	now := time.Now()
	r3, _ := newTestRelayer(t)
	r3.now = func() time.Time { return now }
	for i := 0; i < validGlobalPerMin; i++ {
		if _, _, err := r3.relayWithdraw(ctx, 0, digest(1), digest(2), recipient(400+i), 0, proofWith(0xAA)); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(61 * time.Second)
	if _, _, err := r3.relayWithdraw(ctx, 0, digest(1), digest(2), recipient(500), 0, proofWith(0xAA)); err != nil {
		t.Fatalf("budget did not reset after window: %v", err)
	}
}

// (c) server timeouts and body limits are configured.
func TestServerTimeoutsConfigured(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:0", http.NewServeMux())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("timeouts not configured: %+v", srv)
	}
	if srv.ReadHeaderTimeout > srv.ReadTimeout {
		t.Fatal("ReadHeaderTimeout should not exceed ReadTimeout")
	}
	if srv.MaxHeaderBytes <= 0 {
		t.Fatal("MaxHeaderBytes not configured")
	}
}

func TestServerDropsSlowHeaderClient(t *testing.T) {
	r, _ := newTestRelayer(t)
	srv := newHTTPServer("127.0.0.1:0", r.routes())
	srv.ReadHeaderTimeout = 300 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("POST /withdraw HTTP/1.1\r\nHost: x\r\n")) // never finishes headers
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	start := time.Now()
	if _, err := c.Read(buf); err == nil {
		// server may send a timeout response before closing; fine
	}
	if time.Since(start) > 2500*time.Millisecond {
		t.Fatal("slow header client was not dropped promptly")
	}
}

func TestBodySizeCap(t *testing.T) {
	r, fc := newTestRelayer(t)
	h := r.routes()
	big := []byte(`{"proof":"` + strings.Repeat("ab", maxWithdrawBody/2+10) + `"}`)
	code, body := post(t, h, "/withdraw", "198.51.100.9", big)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /withdraw: got %d %s", code, body)
	}
	code, _ = post(t, h, "/relay-raw", "198.51.100.9", []byte(strings.Repeat("ab", maxRelayRawBody/2+10)))
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /relay-raw: got %d", code)
	}
	code, _ = post(t, h, "/rpc", "198.51.100.9", []byte(strings.Repeat(" ", maxRPCBody+1)))
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /rpc: got %d", code)
	}
	if fc.estimate != 0 || r.validCount() != 0 {
		t.Fatal("oversized body reached verification or consumed quota")
	}
}

func TestClientIPResolution(t *testing.T) {
	req := httptest.NewRequest("POST", "/withdraw", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	if got := httpClientIP(req); got != "" {
		t.Fatalf("loopback without headers should be unknown client: %q", got)
	}
	req.Header.Set("cf-connecting-ip", "192.0.2.44")
	if got := httpClientIP(req); got != "192.0.2.44" {
		t.Fatalf("loopback with cf header: %q", got)
	}
	req.RemoteAddr = "192.0.2.10:5555"
	if got := httpClientIP(req); got != "192.0.2.10" {
		t.Fatalf("remote client must not spoof via header: %q", got)
	}
}
