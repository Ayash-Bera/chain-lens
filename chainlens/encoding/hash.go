package encoding

import "crypto/sha256"

// DoubleSHA256 computes SHA256(SHA256(data)) and returns the 32-byte result.
func DoubleSHA256(data []byte) [32]byte {
	first := sha256.Sum256(data)
	return sha256.Sum256(first[:])
}

// Hash160 computes RIPEMD160(SHA256(data)) and returns the 20-byte result.
func Hash160(data []byte) [20]byte {
	sha := sha256.Sum256(data)
	return Ripemd160(sha[:])
}
