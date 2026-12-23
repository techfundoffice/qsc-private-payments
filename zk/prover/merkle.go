package prover

import (
	"sort"
	"golang.org/x/crypto/sha3"
)

func Keccak256(chunks ...[]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	for _, c := range chunks {
		h.Write(c)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// MerkleTree is a binary Keccak256 Merkle tree over a power-of-2 number of leaves.
// Nodes are 1-indexed: root = nodes[1], leaves = nodes[n .. 2n-1].
type MerkleTree struct {
	N     int
	Depth int
	Nodes [][32]byte
}

func NewMerkleTree(leafHashes [][32]byte) *MerkleTree {
	n := len(leafHashes)
	if n == 0 || (n&(n-1)) != 0 {
		panic("MerkleTree: leaf count must be power of 2")
	}
	depth := 0
	for (1 << depth) < n {
		depth++
	}
	nodes := make([][32]byte, 2*n)
	copy(nodes[n:], leafHashes)
	var pair [64]byte
	for i := n - 1; i >= 1; i-- {
		copy(pair[0:32], nodes[2*i][:])
		copy(pair[32:64], nodes[2*i+1][:])
		nodes[i] = Keccak256(pair[:])
	}
	return &MerkleTree{N: n, Depth: depth, Nodes: nodes}
}

func (m *MerkleTree) Root() [32]byte {
	return m.Nodes[1]
}

// OpenMulti produces a compact deduplicated multi-proof for the given leaf indices.
// The returned slice contains only the sibling hashes not derivable from the opened leaves,
// ordered bottom-up (level = depth-1 down to 0) and left-to-right within each level.
func (m *MerkleTree) OpenMulti(indices []int) [][32]byte {
	// Deduplicate and sort leaf indices ascending.
	cur := uniqueSorted(indices)
	var proof [][32]byte
	levelOffset := m.N
	for lvl := 0; lvl < m.Depth; lvl++ {
		next := make([]int, 0, len(cur))
		i := 0
		for i < len(cur) {
			idx := cur[i]
			sib := idx ^ 1
			if i+1 < len(cur) && cur[i+1] == sib {
				// Both children are present; no proof node needed.
				i += 2
			} else {
				proof = append(proof, m.Nodes[levelOffset+sib])
				i++
			}
			next = append(next, idx>>1)
		}
		cur = next
		levelOffset >>= 1
	}
	return proof
}

// VerifyMulti verifies a deduplicated multi-proof for (indices, leafHashes) against root.
// indices and leafHashes must have the same length; duplicate indices are allowed and must
// have matching leafHashes.
func VerifyMulti(root [32]byte, depth int, indices []int, leafHashes [][32]byte, proof [][32]byte) bool {
	if len(indices) == 0 || len(indices) != len(leafHashes) {
		return false
	}
	type item struct {
		idx int
		h   [32]byte
	}
	items := make([]item, len(indices))
	for i := range indices {
		if indices[i] < 0 || indices[i] >= (1<<depth) {
			return false
		}
		items[i] = item{idx: indices[i], h: leafHashes[i]}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].idx < items[j].idx })
	// Deduplicate and verify consistent hashes for duplicate indices
	cur := make([]item, 0, len(items))
	for _, it := range items {
		if len(cur) > 0 && cur[len(cur)-1].idx == it.idx {
			if cur[len(cur)-1].h != it.h {
				return false
			}
			continue
		}
		cur = append(cur, it)
	}

	pIdx := 0
	var pair [64]byte
	for lvl := 0; lvl < depth; lvl++ {
		next := make([]item, 0, len(cur))
		i := 0
		for i < len(cur) {
			idx := cur[i].idx
			sib := idx ^ 1
			var left, right [32]byte
			if i+1 < len(cur) && cur[i+1].idx == sib {
				left = cur[i].h
				right = cur[i+1].h
				i += 2
			} else {
				if pIdx >= len(proof) {
					return false
				}
				sibHash := proof[pIdx]
				pIdx++
				if idx&1 == 0 {
					left = cur[i].h
					right = sibHash
				} else {
					left = sibHash
					right = cur[i].h
				}
				i++
			}
			copy(pair[0:32], left[:])
			copy(pair[32:64], right[:])
			next = append(next, item{idx: idx >> 1, h: Keccak256(pair[:])})
		}
		cur = next
	}
	return pIdx == len(proof) && len(cur) == 1 && cur[0].h == root
}

func uniqueSorted(xs []int) []int {
	cp := make([]int, len(xs))
	copy(cp, xs)
	sort.Ints(cp)
	out := cp[:0]
	for _, v := range cp {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}
