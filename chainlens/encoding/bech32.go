package encoding

import (
	"fmt"
	"strings"
)

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// Bech32Encode encodes a witness program into a bech32 or bech32m address.
// witver 0 uses bech32 (BIP173), witver >= 1 uses bech32m (BIP350).
func Bech32Encode(hrp string, witver int, program []byte) (string, error) {
	// Convert witness version + program to 5-bit groups
	data := make([]int, 0, 1+len(program)*8/5+1)
	data = append(data, witver)

	// Convert 8-bit program to 5-bit groups
	converted, err := convertBits(program, 8, 5, true)
	if err != nil {
		return "", err
	}
	data = append(data, converted...)

	// Choose encoding constant
	var encodingConst int
	if witver == 0 {
		encodingConst = 1 // bech32
	} else {
		encodingConst = 0x2bc830a3 // bech32m
	}

	checksum := bech32CreateChecksum(hrp, data, encodingConst)
	data = append(data, checksum...)

	var result strings.Builder
	result.WriteString(hrp)
	result.WriteByte('1')
	for _, d := range data {
		result.WriteByte(bech32Charset[d])
	}
	return result.String(), nil
}

func convertBits(data []byte, fromBits, toBits int, pad bool) ([]int, error) {
	acc := 0
	bits := 0
	maxv := (1 << toBits) - 1
	var result []int

	for _, val := range data {
		acc = (acc << fromBits) | int(val)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			result = append(result, (acc>>bits)&maxv)
		}
	}

	if pad {
		if bits > 0 {
			result = append(result, (acc<<(toBits-bits))&maxv)
		}
	} else if bits >= fromBits {
		return nil, fmt.Errorf("excess padding")
	} else if (acc<<(toBits-bits))&maxv != 0 {
		return nil, fmt.Errorf("non-zero padding")
	}

	return result, nil
}

func bech32Polymod(values []int) int {
	gen := [5]int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range values {
		b := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ v
		for i := 0; i < 5; i++ {
			if (b>>i)&1 != 0 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []int {
	result := make([]int, 0, len(hrp)*2+1)
	for _, c := range hrp {
		result = append(result, int(c>>5))
	}
	result = append(result, 0)
	for _, c := range hrp {
		result = append(result, int(c&31))
	}
	return result
}

func bech32CreateChecksum(hrp string, data []int, encodingConst int) []int {
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ encodingConst
	checksum := make([]int, 6)
	for i := 0; i < 6; i++ {
		checksum[i] = (polymod >> (5 * (5 - i))) & 31
	}
	return checksum
}
