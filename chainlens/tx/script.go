package tx

import "encoding/hex"

// ClassifyOutputScript determines the output script type from a scriptPubKey.
func ClassifyOutputScript(script []byte) string {
	n := len(script)
	switch {
	// P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
	case n == 25 && script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
		script[23] == 0x88 && script[24] == 0xac:
		return "p2pkh"
	// P2SH: OP_HASH160 <20> OP_EQUAL
	case n == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87:
		return "p2sh"
	// P2WPKH: OP_0 <20>
	case n == 22 && script[0] == 0x00 && script[1] == 0x14:
		return "p2wpkh"
	// P2WSH: OP_0 <32>
	case n == 34 && script[0] == 0x00 && script[1] == 0x20:
		return "p2wsh"
	// P2TR: OP_1 <32>
	case n == 34 && script[0] == 0x51 && script[1] == 0x20:
		return "p2tr"
	// OP_RETURN
	case n >= 1 && script[0] == 0x6a:
		return "op_return"
	default:
		return "unknown"
	}
}

// ClassifyInputScript determines the input spend type from prevout, scriptSig, and witness.
func ClassifyInputScript(prevoutScript []byte, scriptSig []byte, witness [][]byte) string {
	prevType := ClassifyOutputScript(prevoutScript)

	switch prevType {
	case "p2pkh":
		return "p2pkh"

	case "p2sh":
		// Check if it's nested segwit by examining the redeem script (last push in scriptSig)
		redeem := extractLastPush(scriptSig)
		if redeem != nil {
			redeemType := ClassifyOutputScript(redeem)
			switch redeemType {
			case "p2wpkh":
				return "p2sh-p2wpkh"
			case "p2wsh":
				return "p2sh-p2wsh"
			}
		}
		return "unknown"

	case "p2wpkh":
		return "p2wpkh"

	case "p2wsh":
		return "p2wsh"

	case "p2tr":
		// Keypath: single witness item of 64 or 65 bytes (Schnorr sig)
		if len(witness) == 1 && (len(witness[0]) == 64 || len(witness[0]) == 65) {
			return "p2tr_keypath"
		}
		// Scriptpath: witness has >= 2 items, last item is control block starting with 0xc0 or 0xc1
		if len(witness) >= 2 {
			last := witness[len(witness)-1]
			if len(last) >= 33 && (last[0]&0xFE) == 0xC0 {
				return "p2tr_scriptpath"
			}
		}
		return "p2tr_keypath" // fallback for unusual witness structures

	default:
		return "unknown"
	}
}

// extractLastPush extracts the last push data element from a script.
// This is used for P2SH to find the redeem script.
func extractLastPush(script []byte) []byte {
	if len(script) == 0 {
		return nil
	}
	var lastPush []byte
	i := 0
	for i < len(script) {
		op := script[i]
		i++
		switch {
		case op == 0x00:
			lastPush = []byte{}
		case op >= 0x01 && op <= 0x4b:
			end := i + int(op)
			if end > len(script) {
				return lastPush
			}
			lastPush = script[i:end]
			i = end
		case op == 0x4c: // OP_PUSHDATA1
			if i >= len(script) {
				return lastPush
			}
			size := int(script[i])
			i++
			end := i + size
			if end > len(script) {
				return lastPush
			}
			lastPush = script[i:end]
			i = end
		case op == 0x4d: // OP_PUSHDATA2
			if i+2 > len(script) {
				return lastPush
			}
			size := int(script[i]) | int(script[i+1])<<8
			i += 2
			end := i + size
			if end > len(script) {
				return lastPush
			}
			lastPush = script[i:end]
			i = end
		case op == 0x4e: // OP_PUSHDATA4
			if i+4 > len(script) {
				return lastPush
			}
			size := int(script[i]) | int(script[i+1])<<8 | int(script[i+2])<<16 | int(script[i+3])<<24
			i += 4
			end := i + size
			if end > len(script) {
				return lastPush
			}
			lastPush = script[i:end]
			i = end
		default:
			// Non-push opcode, no data
			lastPush = nil
		}
	}
	return lastPush
}

// WitnessHex returns the witness items as hex strings.
// Empty items become "". Nil witness returns empty slice.
func WitnessHex(witness [][]byte) []string {
	if witness == nil {
		return []string{}
	}
	result := make([]string, len(witness))
	for i, item := range witness {
		result[i] = hex.EncodeToString(item)
	}
	return result
}
