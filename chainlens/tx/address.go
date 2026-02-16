package tx

import "chainlens/encoding"

// DeriveOutputAddress derives the address from an output scriptPubKey and its type.
// Returns nil for op_return, unknown, or types that can't produce addresses.
func DeriveOutputAddress(scriptType string, scriptPubKey []byte) *string {
	var addr string
	switch scriptType {
	case "p2pkh":
		// script: 76 a9 14 <20-byte-hash> 88 ac
		if len(scriptPubKey) >= 23 {
			addr = encoding.Base58CheckEncode(0x00, scriptPubKey[3:23])
		}
	case "p2sh":
		// script: a9 14 <20-byte-hash> 87
		if len(scriptPubKey) >= 22 {
			addr = encoding.Base58CheckEncode(0x05, scriptPubKey[2:22])
		}
	case "p2wpkh":
		// script: 00 14 <20-byte-program>
		if len(scriptPubKey) >= 22 {
			a, err := encoding.Bech32Encode("bc", 0, scriptPubKey[2:22])
			if err == nil {
				addr = a
			}
		}
	case "p2wsh":
		// script: 00 20 <32-byte-program>
		if len(scriptPubKey) >= 34 {
			a, err := encoding.Bech32Encode("bc", 0, scriptPubKey[2:34])
			if err == nil {
				addr = a
			}
		}
	case "p2tr":
		// script: 51 20 <32-byte-program>
		if len(scriptPubKey) >= 34 {
			a, err := encoding.Bech32Encode("bc", 1, scriptPubKey[2:34])
			if err == nil {
				addr = a
			}
		}
	default:
		return nil
	}
	if addr == "" {
		return nil
	}
	return &addr
}

// DeriveInputAddress derives the address for an input from its prevout scriptPubKey.
func DeriveInputAddress(prevoutScriptPubKey []byte) *string {
	scriptType := ClassifyOutputScript(prevoutScriptPubKey)
	return DeriveOutputAddress(scriptType, prevoutScriptPubKey)
}
