//go:build js && wasm

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"syscall/js"

	prover "qsczk"
)

type proveRequest struct {
	ChainID         uint64     `json:"chainId"`
	PoolAddress     string     `json:"poolAddress"`     // 64-byte hex (with or without 0x/Q)
	Pool            uint64     `json:"pool"`
	Root            string     `json:"root"`            // 32-byte hex
	NullifierHash   string     `json:"nullifierHash"`   // 32-byte hex
	Recipient       string     `json:"recipient"`       // 64-byte hex
	Fee             uint64     `json:"fee"`
	NullifierSecret string     `json:"nullifierSecret"` // 32-byte hex (4 canonical Fp)
	Secret          string     `json:"secret"`          // 32-byte hex (4 canonical Fp)
	Siblings        [20]string `json:"siblings"`        // 20 x 32-byte hex
	PathBits        [20]uint8  `json:"pathBits"`        // 20 x 0/1
}

func decodeHex(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"), "Q")
	return hex.DecodeString(s)
}

func parseDigest(s string) ([4]prover.Fp, error) {
	b, err := decodeHex(s)
	if err != nil || len(b) != 32 {
		return [4]prover.Fp{}, fmt.Errorf("bad 32-byte digest")
	}
	var arr [32]byte
	copy(arr[:], b)
	d, ok := prover.Bytes32ToDigest(arr)
	if !ok {
		return [4]prover.Fp{}, fmt.Errorf("non-canonical Goldilocks digest")
	}
	return d, nil
}

func parseAddr64(s string) ([64]byte, error) {
	b, err := decodeHex(s)
	if err != nil || len(b) != 64 {
		return [64]byte{}, fmt.Errorf("bad 64-byte QRVM address")
	}
	var arr [64]byte
	copy(arr[:], b)
	return arr, nil
}

func jsProve(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"error": "missing JSON request"}
	}
	var req proveRequest
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		return map[string]any{"error": "bad json: " + err.Error()}
	}
	poolAddr, err := parseAddr64(req.PoolAddress)
	if err != nil {
		return map[string]any{"error": "poolAddress: " + err.Error()}
	}
	recAddr, err := parseAddr64(req.Recipient)
	if err != nil {
		return map[string]any{"error": "recipient: " + err.Error()}
	}
	root, err := parseDigest(req.Root)
	if err != nil {
		return map[string]any{"error": "root: " + err.Error()}
	}
	nh, err := parseDigest(req.NullifierHash)
	if err != nil {
		return map[string]any{"error": "nullifierHash: " + err.Error()}
	}
	ns, err := parseDigest(req.NullifierSecret)
	if err != nil {
		return map[string]any{"error": "nullifierSecret: " + err.Error()}
	}
	sec, err := parseDigest(req.Secret)
	if err != nil {
		return map[string]any{"error": "secret: " + err.Error()}
	}
	var sibs [20][4]prover.Fp
	for i := 0; i < 20; i++ {
		d, err := parseDigest(req.Siblings[i])
		if err != nil {
			return map[string]any{"error": fmt.Sprintf("sibling[%d]: %v", i, err)}
		}
		sibs[i] = d
	}

	pub := &prover.PublicInputs{
		ChainID:       req.ChainID,
		PoolAddress:   poolAddr,
		Pool:          req.Pool,
		Root:          root,
		NullifierHash: nh,
		Recipient:     recAddr,
		Fee:           req.Fee,
	}
	wit := &prover.Witness{
		NullifierSecret: ns,
		Secret:          sec,
		Siblings:        sibs,
		PathBits:        req.PathBits,
	}
	proof, err := prover.Prove(pub, wit)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	raw := proof.MarshalBinary()
	if err := prover.Verify(pub, proof); err != nil {
		return map[string]any{"error": "self-verify failed: " + err.Error()}
	}
	return map[string]any{
		"proofHex": "0x" + hex.EncodeToString(raw),
		"size":     len(raw),
	}
}

func jsNoteHelpers(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"error": "need nullifierSecretHex, secretHex"}
	}
	ns, err := parseDigest(args[0].String())
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	sec, err := parseDigest(args[1].String())
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	cm := prover.DigestToBytes32(prover.ComputeCommitment(ns, sec))
	nh := prover.DigestToBytes32(prover.ComputeNullifierHash(ns))
	return map[string]any{
		"commitment":    "0x" + hex.EncodeToString(cm[:]),
		"nullifierHash": "0x" + hex.EncodeToString(nh[:]),
	}
}


func jsMerklePath(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"error": "need leavesJson, leafIndex"}
	}
	var leafHexes []string
	if err := json.Unmarshal([]byte(args[0].String()), &leafHexes); err != nil {
		return map[string]any{"error": "bad leaves json: " + err.Error()}
	}
	leafIdx := args[1].Int()
	if leafIdx < 0 || leafIdx >= len(leafHexes) {
		return map[string]any{"error": fmt.Sprintf("leafIndex %d out of range [0, %d)", leafIdx, len(leafHexes))}
	}
	var zeros [20][4]prover.Fp
	cur := prover.EmptyLeaf
	for i := 0; i < 20; i++ {
		zeros[i] = cur
		cur = prover.Poseidon2Hash2(cur, cur)
	}
	level := make([][4]prover.Fp, len(leafHexes))
	for i, h := range leafHexes {
		d, err := parseDigest(h)
		if err != nil {
			return map[string]any{"error": fmt.Sprintf("leaf[%d]: %v", i, err)}
		}
		level[i] = d
	}
	var sibs [20]any
	var bits [20]any
	idx := leafIdx
	for lvl := 0; lvl < 20; lvl++ {
		bits[lvl] = idx & 1
		sibIdx := idx ^ 1
		var sib [4]prover.Fp
		if sibIdx < len(level) {
			sib = level[sibIdx]
		} else {
			sib = zeros[lvl]
		}
		sb := prover.DigestToBytes32(sib)
		sibs[lvl] = "0x" + hex.EncodeToString(sb[:])

		nextLen := (len(level) + 1) / 2
		next := make([][4]prover.Fp, nextLen)
		for i := 0; i < nextLen; i++ {
			l := zeros[lvl]
			if 2*i < len(level) {
				l = level[2*i]
			}
			r := zeros[lvl]
			if 2*i+1 < len(level) {
				r = level[2*i+1]
			}
			next[i] = prover.Poseidon2Hash2(l, r)
		}
		level = next
		idx >>= 1
	}
	rb := prover.DigestToBytes32(level[0])
	return map[string]any{
		"root":     "0x" + hex.EncodeToString(rb[:]),
		"siblings": sibs[:],
		"pathBits": bits[:],
	}
}

func main() {
	js.Global().Set("qscZkProve", js.FuncOf(jsProve))
	js.Global().Set("qscZkNote", js.FuncOf(jsNoteHelpers))
	js.Global().Set("qscZkMerklePath", js.FuncOf(jsMerklePath))
	select {}
}
