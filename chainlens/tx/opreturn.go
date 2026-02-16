package tx

import (
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

// OpReturnInfo holds OP_RETURN payload analysis.
type OpReturnInfo struct {
	DataHex  string
	DataUTF8 *string
	Protocol string
}

// DecodeOpReturn extracts OP_RETURN payload data from a scriptPubKey.
// The script starts with 0x6a (OP_RETURN), followed by push opcodes.
func DecodeOpReturn(script []byte) OpReturnInfo {
	if len(script) == 0 || script[0] != 0x6a {
		return OpReturnInfo{DataHex: "", Protocol: "unknown"}
	}

	// Parse all push operations after OP_RETURN
	var allData []byte
	i := 1
	for i < len(script) {
		op := script[i]
		i++

		var pushData []byte
		switch {
		case op == 0x00:
			// OP_0 pushes empty bytes
			pushData = []byte{}
		case op >= 0x01 && op <= 0x4b:
			// Direct push
			n := int(op)
			if i+n > len(script) {
				break
			}
			pushData = script[i : i+n]
			i += n
		case op == 0x4c: // OP_PUSHDATA1
			if i >= len(script) {
				break
			}
			size := int(script[i])
			i++
			if i+size > len(script) {
				break
			}
			pushData = script[i : i+size]
			i += size
		case op == 0x4d: // OP_PUSHDATA2
			if i+2 > len(script) {
				break
			}
			size := int(script[i]) | int(script[i+1])<<8
			i += 2
			if i+size > len(script) {
				break
			}
			pushData = script[i : i+size]
			i += size
		case op == 0x4e: // OP_PUSHDATA4
			if i+4 > len(script) {
				break
			}
			size := int(script[i]) | int(script[i+1])<<8 | int(script[i+2])<<16 | int(script[i+3])<<24
			i += 4
			if i+size > len(script) {
				break
			}
			pushData = script[i : i+size]
			i += size
		default:
			// Non-push opcode, skip
			continue
		}

		if pushData != nil {
			allData = append(allData, pushData...)
		}
	}

	dataHex := hex.EncodeToString(allData)

	// UTF-8 decode
	var dataUTF8 *string
	if utf8.Valid(allData) {
		s := string(allData)
		dataUTF8 = &s
	}

	// Protocol detection
	protocol := "unknown"
	if strings.HasPrefix(dataHex, "6f6d6e69") {
		protocol = "omni"
	} else if strings.HasPrefix(dataHex, "0109f91102") {
		protocol = "opentimestamps"
	}

	return OpReturnInfo{
		DataHex:  dataHex,
		DataUTF8: dataUTF8,
		Protocol: protocol,
	}
}
