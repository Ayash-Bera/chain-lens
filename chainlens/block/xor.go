package block

import "os"

// XORDecode reads a file and XOR-decodes it with the given key.
// If the key is all zeros, returns the data unchanged.
func XORDecode(path string, key []byte) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if isAllZero(key) || len(key) == 0 {
		return data, nil
	}
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ key[i%len(key)]
	}
	return out, nil
}

func isAllZero(key []byte) bool {
	for _, b := range key {
		if b != 0 {
			return false
		}
	}
	return true
}
