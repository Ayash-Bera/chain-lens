package block

import (
	"encoding/binary"
	"fmt"
)

// DecodeBIP34Height extracts the block height from a coinbase scriptSig.
func DecodeBIP34Height(scriptSig []byte) (int64, error) {
	if len(scriptSig) == 0 {
		return 0, fmt.Errorf("empty coinbase script")
	}
	pushLen := int(scriptSig[0])
	if pushLen < 1 || pushLen > 8 || len(scriptSig) < 1+pushLen {
		return 0, fmt.Errorf("invalid BIP34 push length: %d", pushLen)
	}

	heightBytes := make([]byte, 8)
	copy(heightBytes, scriptSig[1:1+pushLen])
	height := int64(binary.LittleEndian.Uint64(heightBytes))
	return height, nil
}
