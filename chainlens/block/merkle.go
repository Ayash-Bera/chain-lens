package block

import "chainlens/encoding"

// ComputeMerkleRoot computes the merkle root from txid hashes in internal byte order.
func ComputeMerkleRoot(txids [][32]byte) [32]byte {
	if len(txids) == 0 {
		return [32]byte{}
	}
	if len(txids) == 1 {
		return txids[0]
	}

	layer := make([][32]byte, len(txids))
	copy(layer, txids)

	for len(layer) > 1 {
		if len(layer)%2 == 1 {
			layer = append(layer, layer[len(layer)-1])
		}
		var next [][32]byte
		for i := 0; i < len(layer); i += 2 {
			var combined [64]byte
			copy(combined[:32], layer[i][:])
			copy(combined[32:], layer[i+1][:])
			next = append(next, encoding.DoubleSHA256(combined[:]))
		}
		layer = next
	}
	return layer[0]
}
